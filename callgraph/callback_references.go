// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"regexp"
	"sort"
	"strings"
)

// A function handed to an API that runs it (a thread target, a sort
// comparator, a timer callback) is reached through no call expression of its
// own. The registering function gets an implicit reference edge to it, so the
// callback is as reachable as its registrar and no more: a registrar nothing
// calls leaves its callbacks unreachable. The edge is added only when the API
// is a known callback-invoking one at a known argument, and the argument names
// a function; the builder then keeps it only when that function is declared.

// callbackAPI is where a callback-invoking API takes its function: argument
// positions (0-based) and keyword names.
type callbackAPI struct {
	positions []int
	keywords  []string
}

func positional(positions ...int) callbackAPI { return callbackAPI{positions: positions} }

var (
	callbackIdentifier = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
	callbackKeyword    = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)\s*=([^=].*)?$`)
)

// callbackArguments returns the source text of the arguments the API takes a
// function in.
func callbackArguments(args []string, api callbackAPI) []string {
	var out []string
	for i, arg := range args {
		arg = strings.TrimSpace(arg)
		if m := callbackKeyword.FindStringSubmatch(arg); m != nil {
			for _, keyword := range api.keywords {
				if m[1] == keyword {
					out = append(out, strings.TrimSpace(m[2]))
				}
			}
			continue
		}
		for _, position := range api.positions {
			if position == i {
				out = append(out, arg)
			}
		}
	}
	return out
}

// callbackReference builds the reference edge from the call that registers a
// callback to the function it names.
func callbackReference(registrar *FunctionCall, callee FunctionID, arg string) *FunctionCall {
	return &FunctionCall{
		Callee:    callee,
		Raw:       arg,
		FilePath:  registrar.FilePath,
		Line:      registrar.Line,
		StartCol:  registrar.StartCol,
		EndCol:    registrar.EndCol,
		Reference: true,
	}
}

// appendCallbackReference adds a reference unless the same edge from the same
// call is already there.
func appendCallbackReference(out []FunctionCall, ref *FunctionCall) []FunctionCall {
	for i := range out {
		if out[i].Callee == ref.Callee && out[i].Line == ref.Line && out[i].StartCol == ref.StartCol {
			return out
		}
	}
	return append(out, *ref)
}

// indexCallbackReference records a reference edge as an exact call edge when
// its target is a declared function. A target that is not declared adds
// nothing, but in C and C++, where it is an external call: a reference never
// expands to subtypes or name matches.
func (b *Builder) indexCallbackReference(graph *CallGraph, callerKey string, call *FunctionCall, idx dispatchIndexes) {
	key := call.Callee.String()
	if decl, declared := graph.Functions[key]; declared && b.ecosystem == ecosystemRust && decl.EntryKind != "" {
		// A Rust function handed to a framework's registration
		// (`get(handler)`, `.to(handler)`) is that framework's entry point, a
		// root of its own: an edge from the function that registers it would
		// make it one more callee, and a registration in code nothing calls
		// would read it unreachable.
		return
	}
	if b.ecosystem == ecosystemGo && b.indexGoConvertedReference(graph, call, idx) {
		return
	}
	if _, declared := graph.Functions[key]; !declared && b.ecosystem == ecosystemGo && call.Callee.Type != "" {
		// A Go method value names its receiver's type, T or *T, not the
		// spelling the method is declared with.
		key = goMethodOn(graph, call.Callee.Package+"."+call.Callee.Type, call.Callee.Name).String()
	}
	if _, declared := graph.Functions[key]; !declared {
		if b.ecosystem == ecosystemC || b.ecosystem == ecosystemCPP {
			// A C or C++ function the graph does not declare is one of
			// another directory or component: the reference is an external
			// call keyed as a call of the name would be, address_taken in
			// the fragment (graph-algo-c-5, graph-algo-cpp-6). A name a
			// file of the build declares as a macro, an enumerator or a
			// variable is none.
			if b.cNonFunctions[call.Callee.Name] {
				return
			}
			idx.addCallerIndexed(graph.Callers, key, callerKey)
			recordCallEdgeResolution(graph, callerKey, key, EdgeKindExact, "", call)
			return
		}
		if b.ecosystem != ecosystemPython {
			return
		}
		public, ok := pythonPublicPathDeclaration(graph, call.Callee, key)
		if !ok {
			return
		}
		key = public
	}
	idx.addCallerIndexed(graph.Callers, key, callerKey)
	recordCallEdgeResolution(graph, callerKey, key, EdgeKindExact, "", call)
	if call.cpp != nil {
		// The other definitions of an overloaded name.
		for _, edge := range call.cpp.edges {
			idx.addCallerIndexed(graph.Callers, edge.key, callerKey)
			recordCallEdgeResolution(graph, callerKey, edge.key, edge.kind, edge.declaredType, call)
		}
	}
}

// indexGoConvertedReference links a function value converted to a named
// function type of the module, `gopacket.DecodeFunc(decodeARP)`, from that
// type's methods instead of from the function that converts it. A conversion
// calls nothing: it makes a value whose methods call it, when a dynamic call
// dispatches to one (`func (d DecodeFunc) Decode(data []byte, p
// PacketBuilder) error { return d(data, p) }`). An edge from the converting
// function made every decoder gopacket/layers registers in init reachable
// from any use of the package (GO-2026-6122: 5 oracle true negatives read
// unknown). A type of another module, or one without methods, is no
// conversion this can model: it reports false, and the reference stays an
// edge from the function that passes the value.
func (b *Builder) indexGoConvertedReference(graph *CallGraph, call *FunctionCall, idx dispatchIndexes) bool {
	conversion := call.goConversion
	if conversion.Name == "" || graph.Functions[conversion.String()] != nil {
		return false
	}
	methods := idx.goMethodsByType[conversion.Package+"."+conversion.Name]
	if len(methods) == 0 {
		return false
	}
	key := call.Callee.String()
	if _, declared := graph.Functions[key]; !declared && call.Callee.Type != "" {
		key = goMethodOn(graph, call.Callee.Package+"."+call.Callee.Type, call.Callee.Name).String()
	}
	if _, declared := graph.Functions[key]; !declared {
		// Nothing to link; the value still is no call of the converter.
		return true
	}
	for _, methodKey := range methods {
		method := graph.Functions[methodKey]
		site := FunctionCall{FilePath: method.FilePath, Line: method.StartLine, Raw: call.Raw, Reference: true}
		idx.addCallerIndexed(graph.Callers, key, methodKey)
		recordCallEdgeResolution(graph, methodKey, key, EdgeKindExact, "", &site)
	}
	return true
}

// indexGoMethodsByType maps each Go type with methods, `pkg.T`, to its
// methods' keys, sorted; interface methods are left out.
func indexGoMethodsByType(graph *CallGraph) map[string][]string {
	out := make(map[string][]string)
	for key, fn := range graph.Functions {
		if fn.ID.Type == "" || fn.OwnerType == goOwnerInterface {
			continue
		}
		typ := fn.ID.Package + "." + strings.TrimPrefix(fn.ID.Type, "*")
		out[typ] = append(out[typ], key)
	}
	for typ := range out {
		sort.Strings(out[typ])
	}
	return out
}
