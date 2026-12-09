// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"path"
	"strings"
)

// stitch_native_link.go links C and C++ calls by symbol name, the way a
// linker does. A C graph keys a function by the directory its file sits in
// (lz4/lib.LZ4_decompress_safe) and a call the builder could not resolve in
// the caller's own directory by the caller's directory
// (myapp/src.LZ4_decompress_safe), so an exact-key join never reaches the
// library, nor another directory of the same tree. The pass reads every
// external call of a C or C++ fragment that no key of the closure defines
// and joins it to the closure's definitions of its link name: the bare name
// in C, the qualified (scope).name in C++. File-scoped statics never link.
//
// One definition is an exact edge. Several (two component copies, or the
// project and a component, defining the same global) are an edge to each in
// the ambiguous map: a real link picks one by link order, which a source
// scan cannot know, so a finding reached only through them reads unknown
// with ambiguous_symbol.
//
// A call to a name with no definition that is a function-like macro
// (StitchOptions.NativeMacros) is expanded one level: the identifiers its
// body calls are linked as above.

// UnresolvedReasonAmbiguousSymbol is the unresolved_reason of a finding the
// root reaches only through a C or C++ call whose link name several
// components of the closure define (stitch_native_link.go).
const UnresolvedReasonAmbiguousSymbol = "ambiguous_symbol"

// isNativeFragment reports a C or C++ fragment.
func isNativeFragment(fragment Fragment) bool {
	switch fragmentEcosystem(fragment) {
	case "c", "cpp":
		return true
	}
	return false
}

// NativeLinkName is the name a C or C++ function links by, and its arity (-1
// when the spelling gives none). It reads a graph key
// ("lz4/lib.LZ4_decompress_generic", "lib/codec.cpp.(zz).helper",
// "lib.(zz::Decoder).decode#2") or a card's spelling
// ("LZ4_decompress_generic", "(zz::Decoder).decode", "zz::Decoder::decode"):
// the module, directory and file prefix of a key is dropped and a scope in
// parentheses is joined to the name with "::".
func NativeLinkName(key string) (name string, arity int) {
	name, arity, _ = splitNativeKey(key)
	return name, arity
}

// splitNativeKey is NativeLinkName plus the key's prefix: the module and
// directory, or the file for a file-scoped static.
func splitNativeKey(key string) (name string, arity int, prefix string) {
	key = strings.TrimSpace(key)
	arity = -1
	if hash := strings.LastIndex(key, "#"); hash >= 0 && hash+1 < len(key) && allDigits(key[hash+1:]) {
		n := 0
		for _, r := range key[hash+1:] {
			n = n*10 + int(r-'0')
		}
		arity = n
		key = key[:hash]
	}
	if open := strings.Index(key, "("); open >= 0 {
		end := strings.Index(key[open:], ").")
		if end < 0 {
			return "", arity, ""
		}
		scope, method := key[open+1:open+end], key[open+end+2:]
		if method == "" {
			return "", arity, ""
		}
		name = method
		if scope != "" {
			name = scope + "::" + method
		}
		prefix = strings.TrimSuffix(key[:open], ".")
	} else if strings.Contains(key, "::") {
		name = key
	} else {
		// A C name, or a C++ function of the global namespace: the key's
		// last dot-separated part (C identifiers have no dots).
		dot := strings.LastIndex(key, ".")
		name = key[dot+1:]
		if dot >= 0 {
			prefix = key[:dot]
		}
	}
	return strings.TrimPrefix(name, "::"), arity, prefix
}

func allDigits(s string) bool {
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return s != ""
}

// fileScoped reports a function keyed by its file rather than its directory:
// a static, which links only inside its own file.
func fileScoped(fn *Function, prefix string) bool {
	if fn.FilePath == "" || prefix == "" {
		return false
	}
	base := path.Base(strings.ReplaceAll(fn.FilePath, "\\", "/"))
	return prefix == base || strings.HasSuffix(prefix, "/"+base)
}

// nativeLinkIndex maps a link name to the closure's definitions of it.
type nativeLinkIndex struct {
	byName  map[string][]graphNode
	arityOf map[graphNode]int
	macros  map[string][]string
}

func newNativeLinkIndex(closure []ComponentKey, fragments map[ComponentKey]Fragment, macros map[string][]string) *nativeLinkIndex {
	idx := &nativeLinkIndex{byName: map[string][]graphNode{}, arityOf: map[graphNode]int{}, macros: macros}
	for _, key := range closure {
		fragment := fragments[key]
		if !isNativeFragment(fragment) {
			continue
		}
		for i := range fragment.Functions {
			fn := &fragment.Functions[i]
			name, arity, prefix := splitNativeKey(fn.Signature)
			if name == "" || strings.HasPrefix(name, "<") || fileScoped(fn, prefix) {
				continue
			}
			if arity < 0 {
				arity = len(fn.ParameterTypes)
			}
			node := graphNode{Component: key, Function: fn.Signature}
			idx.byName[name] = append(idx.byName[name], node)
			idx.arityOf[node] = arity
		}
	}
	return idx
}

// callLinkName is the name a native external call links by: a C call's
// callee as written (a member or pointer call links nothing), a C++ call's
// qualified target with the caller's module prefix dropped.
func callLinkName(c *ExternalCall, cpp bool) string {
	if !cpp {
		raw := strings.TrimSpace(c.Raw)
		if raw == "" || !isIdentifier(raw) {
			return ""
		}
		return raw
	}
	name, _ := NativeLinkName(c.TargetSignature)
	return name
}

func isIdentifier(s string) bool {
	for i, r := range s {
		switch {
		case r == '_', r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		case i > 0 && r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return s != ""
}

// definitions are the closure's definitions of name. Of several, those whose
// arity is the call's stay when any does (C++ overloads).
func (idx *nativeLinkIndex) definitions(name string, arity int) []graphNode {
	defs := idx.byName[name]
	if len(defs) < 2 || arity < 0 {
		return defs
	}
	var same []graphNode
	for _, d := range defs {
		if idx.arityOf[d] == arity {
			same = append(same, d)
		}
	}
	if len(same) > 0 {
		return same
	}
	return defs
}

// linkTargets are the definitions one call links to, grouped: each group is
// one name the call (or the macro it expands) links, and a group of several
// is ambiguous.
func (idx *nativeLinkIndex) linkTargets(c *ExternalCall, cpp bool) [][]graphNode {
	name := callLinkName(c, cpp)
	if name == "" {
		return nil
	}
	if defs := idx.definitions(name, c.Arity); len(defs) > 0 {
		return [][]graphNode{defs}
	}
	body, ok := idx.macros[name]
	if !ok {
		return nil
	}
	var groups [][]graphNode
	for _, callee := range body {
		if defs := idx.definitions(callee, -1); len(defs) > 0 {
			groups = append(groups, defs)
		}
	}
	return groups
}

// addNativeLinkEdges adds, for each external call of the closure's C and C++
// fragments that no key of the closure defines, an edge to each definition
// of its link name: to adjacency when there is one, else to ambiguous and to
// symbolAmbiguous, which records the edges a symbol made ambiguous.
func addNativeLinkEdges(closure []ComponentKey, fragments map[ComponentKey]Fragment, functionsBySignature map[string][]graphNode, macros map[string][]string, adjacency, ambiguous, symbolAmbiguous map[graphNode][]adjacencyEdge) {
	var idx *nativeLinkIndex
	for _, key := range closure {
		fragment := fragments[key]
		if !isNativeFragment(fragment) {
			continue
		}
		cpp := fragmentEcosystem(fragment) == "cpp"
		for i := range fragment.ExternalCalls {
			c := &fragment.ExternalCalls[i]
			if len(functionsBySignature[c.TargetSignature]) > 0 {
				continue // the key joins; the edge policy decided it
			}
			if idx == nil {
				idx = newNativeLinkIndex(closure, fragments, macros)
			}
			caller := graphNode{Component: key, Function: c.Caller}
			for _, defs := range idx.linkTargets(c, cpp) {
				edges := make([]adjacencyEdge, 0, len(defs))
				for _, d := range defs {
					if d == caller {
						continue
					}
					edges = append(edges, adjacencyEdge{target: d, entryCall: c.EntryCall, line: c.CallSite, resolution: ResolutionExact, declaredType: c.DeclaredType})
				}
				switch {
				case len(edges) == 1:
					adjacency[caller] = append(adjacency[caller], edges[0])
				case len(edges) > 1:
					ambiguous[caller] = append(ambiguous[caller], edges...)
					symbolAmbiguous[caller] = append(symbolAmbiguous[caller], edges...)
				}
			}
		}
	}
}

// ambiguousSymbolOnlyNodes are the nodes of ambiguousOnly the root reaches
// only when a symbol's several definitions are crossed: still unreached with
// every other ambiguous edge.
func ambiguousSymbolOnlyNodes(root ComponentKey, rootFragment Fragment, adjacency, ambiguous, symbolAmbiguous map[graphNode][]adjacencyEdge, ambiguousOnly map[graphNode]bool) map[graphNode]bool {
	if len(symbolAmbiguous) == 0 || len(ambiguousOnly) == 0 {
		return nil
	}
	symbol := make(map[graphNode]map[graphNode]bool, len(symbolAmbiguous))
	for caller, edges := range symbolAmbiguous {
		symbol[caller] = map[graphNode]bool{}
		for _, e := range edges {
			symbol[caller][e.target] = true
		}
	}
	others := make(map[graphNode][]adjacencyEdge, len(ambiguous))
	for caller, edges := range ambiguous {
		for _, e := range edges {
			if !symbol[caller][e.target] {
				others[caller] = append(others[caller], e)
			}
		}
	}
	seeds := make(map[graphNode]bool, len(rootFragment.Functions))
	for i := range rootFragment.Functions {
		seeds[graphNode{Component: root, Function: rootFragment.Functions[i].Signature}] = true
	}
	withoutSymbols := forwardReachableSetOver(seeds, adjacency, others)
	out := make(map[graphNode]bool)
	for node := range ambiguousOnly {
		if !withoutSymbols[node] {
			out[node] = true
		}
	}
	return out
}
