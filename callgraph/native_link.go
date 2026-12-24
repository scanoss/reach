// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"maps"
	"path"
	"path/filepath"
	"slices"
)

// native_link.go joins the C and C++ functions of one tree by symbol name, the
// way a linker does. The builder keys a function by the directory of its file
// (app/lib.encode) and a call it cannot resolve in the caller's directory by
// the caller's (app/src.encode), so a walk back from a function in one
// directory stops before its callers in another. graphfrag links the
// fragments of a stitch the same way (StitchOptions.NativeLink).

// LinkNative merges the C and C++ graphs of one project into one whose calls
// are linked across directories and between the two languages, for a Tracer to
// walk back over. A nil graph is skipped.
//
// A call links when no function has its key and exactly one function outside
// the call's scope defines its name: the bare name of a free function, the
// qualified name of a method. A static never links, and a name with several
// definitions is left alone, because which one runs depends on what the build
// links. The arguments are not read, so a call through a local function
// pointer that has the name of a function links to it.
//
// A call of an undefined name that is a function-like macro links to what the
// macro's body calls, one level deep. macros gives those names, as
// cpreproc.FunctionMacros reads them; nil expands nothing.
//
// The graphs are not to be used afterwards: the result takes their
// declarations and rewrites the callees of the calls it links.
func LinkNative(macros map[string][]string, graphs ...*CallGraph) *CallGraph {
	out := &CallGraph{
		Functions:        map[string]*FunctionDecl{},
		Callers:          map[string][]string{},
		EdgeResolutions:  map[string]EdgeResolution{},
		SourceSupertypes: map[string][]string{},
	}
	for _, g := range graphs {
		if g == nil {
			continue
		}
		for key, fn := range g.Functions {
			if _, taken := out.Functions[key]; !taken {
				out.Functions[key] = fn
			}
		}
		for callee, callers := range g.Callers {
			out.Callers[callee] = appendNew(out.Callers[callee], callers)
		}
		maps.Copy(out.EdgeResolutions, g.EdgeResolutions)
		maps.Copy(out.SourceSupertypes, g.SourceSupertypes)
	}

	definitions := map[string][]*FunctionDecl{}
	for _, fn := range out.Functions {
		if name := nativeSymbol(&fn.ID); name != "" && !nativeStatic(fn) {
			definitions[name] = append(definitions[name], fn)
		}
	}
	unique := func(name string) *FunctionDecl {
		if found := definitions[name]; name != "" && len(found) == 1 {
			return found[0]
		}
		return nil
	}
	linked := map[string][]string{} // the callee as called -> the keys it links to
	for _, fn := range out.Functions {
		var expanded []FunctionCall
		for i := range fn.Calls {
			call := &fn.Calls[i]
			from := call.Callee.String()
			if _, defined := out.Functions[from]; defined || call.Callee.Linkage == LinkageInternal {
				continue
			}
			name := nativeSymbol(&call.Callee)
			if to := unique(name); to != nil {
				call.Callee = to.ID
				linked[from] = appendNew(linked[from], []string{to.ID.String()})
				continue
			}
			if len(definitions[name]) > 0 {
				continue
			}
			for _, inner := range macros[name] {
				if to := unique(inner); to != nil {
					through := *call
					through.Callee = to.ID
					expanded = append(expanded, through)
					linked[from] = appendNew(linked[from], []string{to.ID.String()})
				}
			}
		}
		fn.Calls = append(fn.Calls, expanded...)
	}
	for from, targets := range linked {
		for _, to := range targets {
			out.Callers[to] = appendNew(out.Callers[to], out.Callers[from])
		}
		delete(out.Callers, from)
	}
	return out
}

// nativeSymbol is the name a C or C++ function links by, "" for one that has
// none (a file's initializers). Neither language keys a free function with its
// arity in C, so a C++ call's is dropped: overloads are then several
// definitions, which do not link.
func nativeSymbol(id *FunctionID) string {
	name := BaseFunctionName(id.Name)
	if name == "" || name[0] == '<' {
		return ""
	}
	if id.Type != "" {
		return id.Type + "::" + name
	}
	return name
}

// nativeStatic reports whether a function is visible in its own file only. The
// C++ builder keys such a function by its file.
func nativeStatic(fn *FunctionDecl) bool {
	return fn.ID.Linkage == LinkageInternal ||
		fn.FilePath != "" && path.Base(fn.ID.Package) == filepath.Base(fn.FilePath)
}

func appendNew(list, more []string) []string {
	for _, s := range more {
		if !slices.Contains(list, s) {
			list = append(list, s)
		}
	}
	return list
}
