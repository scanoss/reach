// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "strings"

// maxNamedValueDepth bounds how many `A = B` hops a reference is followed
// before it is left unresolved.
const maxNamedValueDepth = 8

// NamedValue is a string a name in source denotes wherever it is used, in any
// file: a Java `static final` String constant, a Java enum constant's name(),
// a Python module string constant or Enum member. Parsers record it under the
// fully qualified name a use spells (owner type or module path plus the
// member, then any accessor such as ".name()" or ".value"); the graph is per
// ecosystem, so keys of different languages never meet.
type NamedValue struct {
	// Value is the string literal, quotes included. Empty when the
	// declaration names another value.
	Value        string
	DeclaredType string
	FilePath     string
	Line         int
	// ref is the value an initializer like `A = B` names.
	ref *nameRef
	// fixedUnder is the key of an object whose members cannot be reassigned:
	// the class of a Python Enum member, a JavaScript Object.freeze object.
	// Only a write that rebinds that object itself, or something above it,
	// changes the value.
	fixedUnder string
	// unresolvable marks a key that two source files declare differently, or
	// that a file may write at runtime.
	unresolvable bool
	// javaPrivate marks a Java constant declared private: a subclass does
	// not inherit it.
	javaPrivate bool
}

// NamedValueWrite is a NamedValue key a file may change at runtime: through
// an import of the declaring module, `settings.ALG = env` writes
// `app.settings.ALG`.
type NamedValueWrite struct {
	Key string
	// MembersOnly reaches only the keys under Key: the object Key names is
	// passed, aliased or mutated wholesale, so code the scan cannot follow may
	// set any member of it, while a string Key names cannot change through it.
	MembersOnly bool
}

// nameRef is a name in source that may denote a NamedValue, carried with the
// keys it could resolve to. The keys come in precedence tiers, the way the
// language's scoping orders them; the first tier with a recorded value
// decides, and two matches within one tier leave it unresolved.
type nameRef struct {
	expr  string
	tiers [][]string
	// placeholder marks a node that exists only to carry the ref, so the fold
	// drops it when the ref resolves to nothing.
	placeholder bool
	// symbol is the qualified name an imported class denotes
	// (yaml.FullLoader); an argument whose ref resolves to no recorded value
	// passes that symbol itself, see symbolSource.
	symbol string
	// starred marks a symbol only a `from m import *` binds: it passes only
	// when the module's exports resolve it to a class (confirmStarredSymbols).
	starred bool
}

func newNameRef(expr string, tiers [][]string) *nameRef {
	if len(tiers) == 0 {
		return nil
	}
	return &nameRef{expr: expr, tiers: tiers}
}

// withAccessor turns a ref to a member into a ref to the value an accessor of
// that member yields, e.g. `Algo.EC` into `Algo.EC.name()`.
func (r *nameRef) withAccessor(expr, accessor string) *nameRef {
	if r == nil {
		return nil
	}
	tiers := make([][]string, len(r.tiers))
	for i, tier := range r.tiers {
		tiers[i] = make([]string, len(tier))
		for j, key := range tier {
			tiers[i][j] = key + accessor
		}
	}
	return &nameRef{expr: expr, tiers: tiers, placeholder: r.placeholder}
}

// symbolSource is the VALUE an argument naming an imported class
// passes when no recorded value resolves it: the symbol, as a call graph
// writes a value from source (`Loader=yaml.FullLoader` passes yaml.FullLoader).
func symbolSource(ref *nameRef, values map[string]NamedValue, flow *SourceFlow) (SourceNode, bool) {
	if ref.symbol == "" {
		return SourceNode{}, false
	}
	if _, recorded := ref.lookup(values); recorded {
		// A module variable the scan saw: its value decides, or nothing does.
		return SourceNode{}, false
	}
	return SourceNode{Type: sourceNodeValue, Value: ref.symbol, Flow: flow}, true
}

func recordNamedValueWrite(analysis *FileAnalysis, write NamedValueWrite) {
	analysis.NamedValueWrites = append(analysis.NamedValueWrites, write)
}

func recordNamedValue(analysis *FileAnalysis, key string, value NamedValue) {
	if analysis.NamedValues == nil {
		analysis.NamedValues = make(map[string]NamedValue)
	}
	analysis.NamedValues[key] = value
}

// mergeNamedValues adds one file's values and writes to the graph. A key
// that another file already declares with a different value becomes
// unresolvable.
func mergeNamedValues(graph *CallGraph, analysis *FileAnalysis) {
	for _, write := range analysis.NamedValueWrites {
		if graph.namedValueWrites == nil {
			graph.namedValueWrites = make(map[string]bool)
		}
		graph.namedValueWrites[write.Key] = graph.namedValueWrites[write.Key] || !write.MembersOnly
	}
	if len(analysis.NamedValues) == 0 {
		return
	}
	if graph.NamedValues == nil {
		graph.NamedValues = make(map[string]NamedValue, len(analysis.NamedValues))
	}
	for key, value := range analysis.NamedValues {
		existing, ok := graph.NamedValues[key]
		if !ok {
			graph.NamedValues[key] = value
			continue
		}
		if existing.ref == nil && value.ref == nil && existing.Value == value.Value {
			continue
		}
		existing.unresolvable = true
		graph.NamedValues[key] = existing
	}
}

// markWrittenNamedValues makes unresolvable every value a recorded write
// reaches: a write of a key reaches it and every key under it, and a
// members-only write every key under it.
func markWrittenNamedValues(graph *CallGraph) {
	if len(graph.namedValueWrites) == 0 {
		return
	}
	for key, value := range graph.NamedValues {
		if !value.unresolvable && namedValueWritten(key, value.fixedUnder, graph.namedValueWrites) {
			value.unresolvable = true
			graph.NamedValues[key] = value
		}
	}
}

func namedValueWritten(key, fixedUnder string, writes map[string]bool) bool {
	reaches := func(prefix string, keyWritten bool) bool {
		if fixedUnder == "" || len(prefix) < len(fixedUnder) {
			return true
		}
		// A write at or under a fixed object can only rebind the object
		// itself.
		return prefix == fixedUnder && keyWritten
	}
	if keyWritten := writes[key]; keyWritten && reaches(key, true) {
		return true
	}
	for i := strings.LastIndexByte(key, '.'); i > 0; i = strings.LastIndexByte(key[:i], '.') {
		if keyWritten, ok := writes[key[:i]]; ok && reaches(key[:i], keyWritten) {
			return true
		}
	}
	return false
}

// foldNamedValues rewrites every source node whose name resolves to exactly
// one recorded value into the shape a same-class final field already has: a
// FIELD at the declaration with the literal as its one VALUE child. It runs
// once every file is parsed, since the declaring file may be parsed after the
// one using the name.
func foldNamedValues(graph *CallGraph) {
	if graph == nil {
		return
	}
	markWrittenNamedValues(graph)
	for _, fn := range graph.Functions {
		fn.ReturnSources = foldNamedValueNodes(fn.ReturnSources, graph.NamedValues)
		for i := range fn.Calls {
			for j, sources := range fn.Calls[i].ArgumentSources {
				confirmStarredSymbols(sources, graph.PythonExports)
				fn.Calls[i].ArgumentSources[j] = foldNamedValueNodesWith(sources, graph.NamedValues, true)
			}
		}
		if fn.InferredReturn != nil {
			fn.InferredReturn.Provenance = foldNamedValueNodes(fn.InferredReturn.Provenance, graph.NamedValues)
		}
	}
}

// confirmStarredSymbols keeps the symbol of a name only a `from m import *`
// binds when the module's exports resolve that name to a class of the
// project (yaml.SafeLoader -> yaml.loader.(SafeLoader)); anything else, a
// builtin, a function or a name no starred module defines, passes nothing.
func confirmStarredSymbols(nodes []SourceNode, exports map[string]string) {
	for i := range nodes {
		confirmStarredSymbols(nodes[i].SourceNodes, exports)
		ref := nodes[i].nameRef
		if ref == nil || !ref.starred {
			continue
		}
		if target := exports[ref.symbol]; !strings.HasSuffix(target, ")") || !strings.Contains(target, ".(") {
			ref.symbol = ""
		}
	}
}

func foldNamedValueNodes(nodes []SourceNode, values map[string]NamedValue) []SourceNode {
	return foldNamedValueNodesWith(nodes, values, false)
}

// foldNamedValueNodesWith folds nodes; symbols lets an argument's ref to an
// imported class with no recorded value pass the symbol itself.
func foldNamedValueNodesWith(nodes []SourceNode, values map[string]NamedValue, symbols bool) []SourceNode {
	if len(nodes) == 0 {
		return nodes
	}
	kept := nodes[:0]
	for i := range nodes {
		node := nodes[i]
		node.SourceNodes = foldNamedValueNodesWith(node.SourceNodes, values, symbols)
		node.runtime.resolveKey(values)
		ref := node.nameRef
		node.nameRef = nil
		if ref != nil {
			if value, ok := resolveNamedValue(values, ref, 0, nil); ok {
				node = SourceNode{
					Type:         sourceNodeField,
					Name:         ref.expr,
					DeclaredType: value.DeclaredType,
					Location:     &SourceLocation{FilePath: value.FilePath, Line: value.Line},
					SourceNodes:  []SourceNode{{Type: sourceNodeValue, Value: value.Value}},
					Flow:         node.Flow,
				}
			} else if sym, ok := symbolSource(ref, values, node.Flow); symbols && ok {
				node = sym
			} else if ref.placeholder {
				continue
			}
		}
		kept = append(kept, node)
	}
	if len(kept) == 0 {
		return nil
	}
	return kept
}

// resolveNamedValue returns the value ref denotes, with the literal of the
// final link when its initializer names another value.
func resolveNamedValue(values map[string]NamedValue, ref *nameRef, depth int, visiting map[string]bool) (NamedValue, bool) {
	key, ok := ref.lookup(values)
	if !ok {
		return NamedValue{}, false
	}
	value := values[key]
	if value.unresolvable {
		return NamedValue{}, false
	}
	if value.ref == nil {
		return value, value.Value != ""
	}
	if depth >= maxNamedValueDepth || visiting[key] {
		return NamedValue{}, false
	}
	if visiting == nil {
		visiting = make(map[string]bool)
	}
	visiting[key] = true
	target, ok := resolveNamedValue(values, value.ref, depth+1, visiting)
	if !ok {
		return NamedValue{}, false
	}
	value.Value = target.Value
	return value, true
}

func (r *nameRef) lookup(values map[string]NamedValue) (string, bool) {
	for _, tier := range r.tiers {
		match := ""
		for _, key := range tier {
			if _, ok := values[key]; !ok || key == match {
				continue
			}
			if match != "" {
				return "", false
			}
			match = key
		}
		if match != "" {
			return match, true
		}
	}
	return "", false
}
