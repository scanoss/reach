// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"strconv"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/perf"
)

// CompactExtrasFunc is an optional callback invoked by WriteCompactWithExtras
// right after the structural sections up through call_anchors have been
// written, giving domain callers (such as crypto-finder) access to the
// function index and scan metadata to append domain-specific JSON fields
// (e.g. crypto_annotations, supporting_calls, crypto_entry_points) without
// duplicating structural fragment serialization.
type CompactExtrasFunc func(
	functionIndex map[string]int,
	meta *graphfrag.GraphFragmentScanMetadata,
	writeField func(name string, value any) error,
) error

// WriteCompact writes the structural graph fragment of in to dst as compact
// JSON with internal_edges_compact, internal_edge_strings, and the wire
// elisions RestoreElided restores (SharedEntryCalls, ImplicitSourceFiles,
// DerivedFunctionNames, DerivedTargetNames).
//
// schema_version is written first with no leading whitespace ({"schema_version":...)
// so the output is immediately accepted as a compact structural export without
// an extra parse-and-recompact pass.
func WriteCompact(dst io.Writer, in Input) error {
	return WriteCompactWithExtras(dst, in, nil)
}

// WriteCompactWithExtras is WriteCompact with an optional domain callback
// invoked before scan_metadata is finalized.
func WriteCompactWithExtras(dst io.Writer, in Input, extras CompactExtrasFunc) error {
	bw := bufio.NewWriterSize(dst, 1<<20)
	w := &compactJSONWriter{w: bw}
	if err := w.write(in, extras); err != nil {
		return err
	}
	return bw.Flush()
}

type compactJSONWriter struct {
	w                    *bufio.Writer
	needComma            bool
	scratch              []byte
	functionKeys         []string
	functionFiles        []string
	derivedFunctionNames bool
	derivedTargetNames   bool
}

func (w *compactJSONWriter) setElided(meta *graphfrag.GraphFragmentScanMetadata) {
	meta.SharedEntryCalls = true
	meta.ImplicitSourceFiles = true
	meta.DerivedFunctionNames = w.derivedFunctionNames
	meta.DerivedTargetNames = w.derivedTargetNames
}

func (w *compactJSONWriter) write(in Input, extras CompactExtrasFunc) error {
	if _, err := w.w.WriteString("{"); err != nil {
		return err
	}
	if err := w.writeField("schema_version", schemaVersion(in.Graph)); err != nil {
		return err
	}
	meta := NewScanMetadata(in.Ecosystem, in.RootModule, in.Graph != nil)
	meta.ToolName = in.ToolName
	meta.ToolVersion = in.ToolVersion
	if in.Graph == nil {
		if err := w.writeField("scan_metadata", meta); err != nil {
			return err
		}
		_, err := w.w.WriteString("}")
		return err
	}

	ctx := NewContext(in)

	span := perf.Start("export.graph_fragment.functions")
	functionIndex, count, err := w.writeFunctions(&ctx)
	span.End()
	if err != nil {
		return err
	}
	meta.FunctionCount = count

	span = perf.Start("export.graph_fragment.edges")
	sourceLines := NewFragmentSourceLines(&ctx)
	sourceLines.AddIncludes()
	meta.InternalEdges, meta.ExternalCalls, err = w.writeEdges(&ctx, functionIndex, sourceLines)
	span.End()
	if err != nil {
		return err
	}

	if err := w.writeConstantRefs(&ctx, functionIndex, sourceLines); err != nil {
		return err
	}
	if extras != nil {
		if err := extras(functionIndex, &meta, w.writeField); err != nil {
			return err
		}
	}

	supertypes := in.Graph.ExportSupertypes()
	if supertypes == nil && len(in.Graph.CPPBases) > 0 {
		supertypes = in.Graph.CPPBases
	}
	if len(supertypes) > 0 {
		if err := w.writeField("supertypes", supertypes); err != nil {
			return err
		}
	}
	if providers := in.Graph.ServiceProviders; len(providers) > 0 {
		if err := w.writeField("service_providers", providers); err != nil {
			return err
		}
	}
	if text := sourceLines.Text(); len(text) > 0 {
		if err := w.writeField("source_lines", text); err != nil {
			return err
		}
	}
	if signatures := BuildGraphFragmentExternalSignatures(&ctx); len(signatures) > 0 {
		if err := w.writeField("external_signatures", signatures); err != nil {
			return err
		}
	}
	if err := w.writeRebindLines(&ctx, functionIndex, &meta); err != nil {
		return err
	}
	if err := w.writeGoGuards(&ctx, functionIndex, &meta); err != nil {
		return err
	}
	if err := w.writeImportsAndItems(&ctx); err != nil {
		return err
	}
	if exports := FragmentExports(in.Graph); len(exports) > 0 {
		if err := w.writeField("exports", exports); err != nil {
			return err
		}
	}
	if err := w.writePublicPaths(in.Graph); err != nil {
		return err
	}
	w.setElided(&meta)
	if err := w.writeField("scan_metadata", meta); err != nil {
		return err
	}
	_, err = w.w.WriteString("}")
	return err
}

func (w *compactJSONWriter) writePublicPaths(graph *callgraph.CallGraph) error {
	if paths := graph.PythonPublicPaths; len(paths) > 0 {
		if err := w.writeField("public_paths", paths); err != nil {
			return err
		}
	}
	if paths := graph.PublicTypePaths; len(paths) > 0 {
		return w.writeField("public_type_paths", paths)
	}
	return nil
}

func (w *compactJSONWriter) writeImportsAndItems(ctx *Context) error {
	for _, f := range []struct {
		name  string
		build func() (any, int)
	}{
		{"imports", func() (any, int) { v := BuildGraphFragmentImports(ctx); return v, len(v) }},
		{"go_values", func() (any, int) { v := BuildGraphFragmentGoValues(ctx); return v, len(v) }},
		{"go_blocks", func() (any, int) { v := BuildGraphFragmentGoBlocks(ctx); return v, len(v) }},
		{"object_literals", func() (any, int) { v := BuildGraphFragmentObjectLiterals(ctx); return v, len(v) }},
		{"property_reads", func() (any, int) { v := BuildGraphFragmentPropertyReads(ctx); return v, len(v) }},
		{"items", func() (any, int) { v := BuildGraphFragmentItems(ctx); return v, len(v) }},
		{"binary_exprs", func() (any, int) { v := BuildGraphFragmentBinaryExprs(ctx); return v, len(v) }},
		{"strings", func() (any, int) { v := BuildGraphFragmentStrings(ctx); return v, len(v) }},
	} {
		v, n := f.build()
		if n == 0 {
			continue
		}
		if err := w.writeField(f.name, v); err != nil {
			return err
		}
	}
	return nil
}

func (w *compactJSONWriter) writeFunctions(ctx *Context) (map[string]int, int, error) {
	if err := w.startArrayField("functions"); err != nil {
		return nil, 0, err
	}
	functionIndex := make(map[string]int, len(ctx.Graph.Functions))
	functions := make([]graphfrag.GraphFragmentFunction, 0, len(ctx.Graph.Functions))
	w.functionKeys, w.functionFiles = nil, nil
	for _, key := range SortedKeys(ctx.Graph.Functions) {
		decl := ctx.Graph.Functions[key]
		fn := BuildGraphFragmentFunction(ctx, decl.ID, decl)
		graphfrag.ElideRawSourceFiles(fn.ReturnSources, fn.FilePath)
		functionIndex[key] = len(functions)
		w.functionKeys = append(w.functionKeys, key)
		w.functionFiles = append(w.functionFiles, fn.FilePath)
		functions = append(functions, fn)
	}
	w.derivedFunctionNames = graphfrag.ElideFunctionNames(functions)
	for i := range functions {
		if err := w.writeArrayElement(i, functions[i]); err != nil {
			return nil, 0, err
		}
	}
	return functionIndex, len(functions), w.endArrayField()
}

func (w *compactJSONWriter) functionFile(functionIndex map[string]int, key string) string {
	if index, ok := functionIndex[key]; ok {
		return w.functionFiles[index]
	}
	return ""
}

func (w *compactJSONWriter) writeEdges(ctx *Context, functionIndex map[string]int, sourceLines *FragmentSourceLines) (int, int, error) {
	stringInterner := newFragmentStringInterner()
	if err := w.startArrayField("internal_edges_compact"); err != nil {
		return 0, 0, err
	}

	internalCount := 0
	var pending *graphfrag.GraphFragmentEdge
	var pendingEntryCall []byte
	var externalCalls []graphfrag.GraphFragmentExternal
	sharer := graphfrag.NewEntryCallSharer()
	flush := func() error {
		if pending == nil {
			return nil
		}
		compact := compactGraphFragmentEdge(*pending, functionIndex, stringInterner)
		entryCall := pendingEntryCall
		if compact.EntryCall != nil && entryCall == nil {
			data, err := json.Marshal(compact.EntryCall)
			if err != nil {
				return err
			}
			entryCall = data
		}
		entryCall = sharer.Share(w.functionKeys[compact.Caller], compact.Line, compact.StartCol, compact.EndCol, compact.Arity, entryCall)
		compact.EntryCall = sharedEntryCall(compact.EntryCall, entryCall)
		if err := w.writeCompactEdge(internalCount, compact, entryCall); err != nil {
			return err
		}
		internalCount++
		return nil
	}

	prepare := func(edges *FragmentEdges) {
		for i := range edges.Internal {
			graphfrag.ElideCallSiteFiles(edges.Internal[i].EntryCall, w.functionFile(functionIndex, edges.Internal[i].CallerKey))
		}
		encodeFragmentEntryCalls(edges)
	}
	var err error
	ForEachFragmentEdges(ctx, SortedKeys(ctx.Graph.Callers), prepare, func(edges FragmentEdges) bool {
		for i := range edges.Internal {
			edge := edges.Internal[i]
			sourceLines.AddInternal(edge)
			if pending != nil && FragmentEdgeSameKey(*pending, edge) {
				*pending = edge
				pendingEntryCall = edges.EntryCalls[i]
				continue
			}
			if err = flush(); err != nil {
				return false
			}
			pending = &edge
			pendingEntryCall = edges.EntryCalls[i]
		}
		for i := range edges.External {
			sourceLines.AddExternal(&edges.External[i])
		}
		externalCalls = append(externalCalls, edges.External...)
		return true
	})
	if err != nil {
		return 0, 0, fmt.Errorf("fragbuild: emit fragment edge: %w", err)
	}
	if err := flush(); err != nil {
		return 0, 0, err
	}
	if err := w.endArrayField(); err != nil {
		return 0, 0, err
	}
	if err := writeCompactArrayField(w, "internal_edge_strings", stringInterner.values, true); err != nil {
		return 0, 0, err
	}

	externalCalls = SortedFragmentExternalCalls(externalCalls)
	for i := range externalCalls {
		call := &externalCalls[i]
		graphfrag.ElideCallSiteFiles(call.EntryCall, w.functionFile(functionIndex, call.CallerKey))
		var entryCall []byte
		if call.EntryCall != nil {
			if entryCall, err = json.Marshal(call.EntryCall); err != nil {
				return 0, 0, err
			}
		}
		entryCall = sharer.Share(call.CallerKey, call.Line, call.StartCol, call.EndCol, call.Arity, entryCall)
		call.EntryCall = sharedEntryCall(call.EntryCall, entryCall)
	}
	w.derivedTargetNames = graphfrag.ElideTargetNames(externalCalls)
	if err := writeCompactArrayField(w, "external_calls", externalCalls, true); err != nil {
		return 0, 0, err
	}
	return internalCount, len(externalCalls), nil
}

func encodeFragmentEntryCalls(edges *FragmentEdges) {
	edges.EntryCalls = make([][]byte, len(edges.Internal))
	for i := range edges.Internal {
		if call := edges.Internal[i].EntryCall; call != nil {
			if data, err := json.Marshal(call); err == nil {
				edges.EntryCalls[i] = data
			}
		}
	}
}

func sharedEntryCall(call *graphfrag.GraphFragmentCallSite, shared []byte) *graphfrag.GraphFragmentCallSite {
	switch {
	case shared == nil:
		return nil
	case string(shared) == "{}":
		return &graphfrag.GraphFragmentCallSite{}
	default:
		return call
	}
}

func (w *compactJSONWriter) writeGoGuards(ctx *Context, functionIndex map[string]int, meta *graphfrag.GraphFragmentScanMetadata) error {
	meta.GoGuards = ctx.Ecosystem == EcosystemGo
	if guards := BuildGraphFragmentGoGuards(ctx, functionIndex); len(guards) > 0 {
		return w.writeField("go_guards", guards)
	}
	return nil
}

func (w *compactJSONWriter) writeRebindLines(ctx *Context, functionIndex map[string]int, meta *graphfrag.GraphFragmentScanMetadata) error {
	meta.RebindLines = WritesRebindLines(ctx)
	rebinds := BuildGraphFragmentRebinds(ctx, functionIndex)
	return writePositionalField(w, "rebind_lines", rebinds, w.functionKeys, nil, graphfrag.AppendRebindJSON,
		func(r *graphfrag.GraphFragmentRebind) (int, int, int) { return r.Function, 0, 0 })
}

func (w *compactJSONWriter) writeConstantRefs(ctx *Context, functionIndex map[string]int, sourceLines *FragmentSourceLines) error {
	refs := BuildGraphFragmentConstantRefs(ctx, functionIndex)
	for i := range refs {
		graphfrag.ElideParameterFiles(refs[i].Operand, w.functionFiles[refs[i].Function])
	}
	if err := writePositionalField(w, "constant_refs", refs, w.functionKeys, sourceLines, graphfrag.AppendConstantRefJSON,
		func(r *graphfrag.GraphFragmentConstantRef) (int, int, int) { return r.Function, r.Line, r.EndLine }); err != nil {
		return err
	}
	stores := BuildGraphFragmentAttributeStores(ctx, functionIndex)
	for i := range stores {
		graphfrag.ElideParameterFiles(&stores[i].Value, w.functionFiles[stores[i].Function])
	}
	if err := writePositionalField(w, "attribute_stores", stores, w.functionKeys, sourceLines, graphfrag.AppendAttributeStoreJSON,
		func(s *graphfrag.GraphFragmentAttributeStore) (int, int, int) { return s.Function, s.Line, s.EndLine }); err != nil {
		return err
	}
	if err := writePositionalField(w, "local_bindings", BuildGraphFragmentLocalBindings(ctx, functionIndex), w.functionKeys, sourceLines,
		graphfrag.AppendLocalBindingJSON, func(b *graphfrag.GraphFragmentLocalBinding) (int, int, int) { return b.Function, 0, 0 }); err != nil {
		return err
	}
	declarations, casts := BuildGraphFragmentDeclarations(ctx, functionIndex)
	if err := writePositionalField(w, "declarations", declarations, w.functionKeys, sourceLines, graphfrag.AppendDeclarationJSON,
		func(d *graphfrag.GraphFragmentDeclaration) (int, int, int) { return d.Function, d.Line, d.EndLine }); err != nil {
		return err
	}
	if err := writePositionalField(w, "casts", casts, w.functionKeys, sourceLines, graphfrag.AppendCastJSON,
		func(c *graphfrag.GraphFragmentCast) (int, int, int) { return c.Function, c.Line, c.EndLine }); err != nil {
		return err
	}
	anchors := BuildGraphFragmentCallAnchors(ctx, functionIndex)
	for i := range anchors {
		for _, sources := range anchors[i].ArgumentSources {
			graphfrag.ElideRawSourceFiles(sources, w.functionFiles[anchors[i].Function])
		}
	}
	return writePositionalField(w, "call_anchors", anchors, w.functionKeys, sourceLines, graphfrag.AppendCallAnchorJSON,
		func(a *graphfrag.GraphFragmentCallAnchor) (int, int, int) { return a.Function, 0, 0 })
}

func writePositionalField[T any](w *compactJSONWriter, name string, items []T, keys []string, sourceLines *FragmentSourceLines,
	appendJSON func([]byte, T) []byte, at func(*T) (int, int, int),
) error {
	if len(items) == 0 {
		return nil
	}
	if err := w.startArrayField(name); err != nil {
		return err
	}
	for i := range items {
		function, line, endLine := at(&items[i])
		if sourceLines != nil {
			sourceLines.Add(keys[function], line, endLine)
		}
		if i == 0 {
			w.scratch = w.scratch[:0]
		} else {
			w.scratch = append(w.scratch[:0], ',')
		}
		w.scratch = appendJSON(w.scratch, items[i])
		if _, err := w.w.Write(w.scratch); err != nil {
			return err
		}
	}
	return w.endArrayField()
}

func (w *compactJSONWriter) startField(name string) error {
	if w.needComma {
		if err := w.w.WriteByte(','); err != nil {
			return err
		}
	}
	w.needComma = true
	_, err := fmt.Fprintf(w.w, "%q:", name)
	return err
}

func (w *compactJSONWriter) writeField(name string, value any) error {
	if err := w.startField(name); err != nil {
		return err
	}
	return writeJSONValue(w.w, value)
}

func (w *compactJSONWriter) startArrayField(name string) error {
	if err := w.startField(name); err != nil {
		return err
	}
	return w.w.WriteByte('[')
}

func (w *compactJSONWriter) writeArrayElement(index int, value any) error {
	if index > 0 {
		if err := w.w.WriteByte(','); err != nil {
			return err
		}
	}
	return writeJSONValue(w.w, value)
}

func (w *compactJSONWriter) endArrayField() error {
	return w.w.WriteByte(']')
}

func (w *compactJSONWriter) writeCompactEdge(index int, edge graphfrag.GraphFragmentCompactEdge, entryCall []byte) error {
	if edge.EntryCall != nil && entryCall == nil {
		return w.writeArrayElement(index, edge)
	}
	if index == 0 {
		w.scratch = w.scratch[:0]
	} else {
		w.scratch = append(w.scratch[:0], ',')
	}
	w.scratch = appendCompactFragmentEdge(w.scratch, edge, entryCall)
	_, err := w.w.Write(w.scratch)
	return err
}

func appendCompactFragmentEdge(dst []byte, edge graphfrag.GraphFragmentCompactEdge, entryCall []byte) []byte {
	values := [...]int{
		edge.Caller, edge.Callee, edge.Line, edge.Resolution, edge.DeclaredType, edge.MethodName,
		edge.Arity, edge.ReceiverVar, edge.AssignedVar, edge.ChainID, edge.StartCol, edge.EndCol,
		edge.ResolvedReceiverType, edge.EndLine,
	}
	fields := values[:]
	if edge.EndLine == 0 {
		fields = values[:len(values)-1]
	}
	last := len(fields) - 1
	for last >= 0 && fields[last] == 0 {
		last--
	}
	if edge.EntryCall != nil {
		last = len(fields)
	}
	dst = append(dst, '[')
	for i := 0; i <= last; i++ {
		if i > 0 {
			dst = append(dst, ',')
		}
		if i == len(fields) {
			dst = append(dst, entryCall...)
			continue
		}
		dst = strconv.AppendInt(dst, int64(fields[i]), 10)
	}
	return append(dst, ']')
}

func writeCompactArrayField[T any](w *compactJSONWriter, name string, values []T, omitEmpty bool) error {
	if omitEmpty && len(values) == 0 {
		return nil
	}
	if err := w.startArrayField(name); err != nil {
		return err
	}
	for i := range values {
		if err := w.writeArrayElement(i, values[i]); err != nil {
			return err
		}
	}
	return w.endArrayField()
}

type fragmentStringInterner struct {
	values  []string
	indexes map[string]int
}

func newFragmentStringInterner() *fragmentStringInterner {
	return &fragmentStringInterner{
		values:  []string{""},
		indexes: map[string]int{"": 0},
	}
}

func (i *fragmentStringInterner) index(value string) int {
	if idx, ok := i.indexes[value]; ok {
		return idx
	}
	idx := len(i.values)
	i.values = append(i.values, value)
	i.indexes[value] = idx
	return idx
}

func compactGraphFragmentEdge(edge graphfrag.GraphFragmentEdge, functionIndex map[string]int, stringInterner *fragmentStringInterner) graphfrag.GraphFragmentCompactEdge {
	return graphfrag.GraphFragmentCompactEdge{
		Caller:               functionIndex[edge.CallerKey],
		Callee:               functionIndex[edge.CalleeKey],
		Line:                 edge.Line,
		Resolution:           stringInterner.index(edge.Resolution),
		DeclaredType:         stringInterner.index(edge.DeclaredType),
		MethodName:           stringInterner.index(edge.MethodName),
		Arity:                edge.Arity,
		ReceiverVar:          stringInterner.index(edge.ReceiverVar),
		AssignedVar:          stringInterner.index(edge.AssignedVar),
		ChainID:              stringInterner.index(edge.ChainID),
		StartCol:             edge.StartCol,
		EndCol:               edge.EndCol,
		ResolvedReceiverType: stringInterner.index(edge.ResolvedReceiverType),
		EndLine:              edge.EndLine,
		EntryCall:            edge.EntryCall,
	}
}

func writeJSONValue(dst io.Writer, value any) error {
	trimmer := trailingNewlineTrimmer{dst: dst}
	enc := json.NewEncoder(&trimmer)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(value); err != nil {
		return err
	}
	return trimmer.Flush()
}

type trailingNewlineTrimmer struct {
	dst     io.Writer
	held    byte
	hasHeld bool
}

func (w *trailingNewlineTrimmer) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if w.hasHeld {
		if _, err := w.dst.Write([]byte{w.held}); err != nil {
			return 0, err
		}
		w.hasHeld = false
	}
	if len(p) > 1 {
		if _, err := w.dst.Write(p[:len(p)-1]); err != nil {
			return 0, err
		}
	}
	w.held = p[len(p)-1]
	w.hasHeld = true
	return len(p), nil
}

func (w *trailingNewlineTrimmer) Flush() error {
	if !w.hasHeld {
		return nil
	}
	if w.held == '\n' {
		w.hasHeld = false
		return nil
	}
	_, err := w.dst.Write([]byte{w.held})
	w.hasHeld = false
	return err
}
