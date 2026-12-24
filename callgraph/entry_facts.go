// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"
	"unicode"
)

// EntryRef names a function that source code hands to a framework instead of
// calling it: the handler of app.get('/x', handler), the view of a Django
// path('x/', views.index), a Go http.HandleFunc("/", handle).
type EntryRef struct {
	// Function is the handler's identity as the registering file spells it.
	// A Go method matches with a pointer or a value receiver: the method
	// value s.handleLogin does not say which.
	Function FunctionID
	// AllExported matches every exported method of Function.Type, whose Name
	// is empty: a gRPC service implementation.
	AllExported bool
	// Interface narrows AllExported to the methods of the generated service
	// interface (Package is its import path, Type its name, as KeysServer):
	// the methods the graph declares for it, else the exported methods with
	// a gRPC signature. Go only.
	Interface FunctionID
	// EmbeddedInterface is the generated service interface behind an embedded
	// type (KeysServer for UnimplementedKeysServer). It narrows AllExported to
	// the interface's methods when the graph declares it. Go only.
	EmbeddedInterface FunctionID
	// Constructor says Function is a function that returns the value
	// registered, not its type: the types it builds are the ones named.
	Constructor bool
	// Producers says Function names the generated interface itself, the type
	// of the registered value: the types it roots are the ones the functions
	// that declare that interface as their result build.
	Producers bool
	// GRPCRegistrar says the registrar argument of the register call is a
	// gRPC server or gateway mux, by its type in the registering file.
	// Otherwise RegistrarFunc and RegistrarIndex name the function and the
	// result the registrar comes from. Go only.
	GRPCRegistrar bool
	// FileImportsGRPC says the registrar is a variable of no known type and
	// the registering file imports google.golang.org/grpc: the evidence there
	// is when the function it comes from is outside the graph.
	FileImportsGRPC bool
	RegistrarFunc   FunctionID
	RegistrarIndex  int
	// Module says Function.Package is a Python module path, as an import
	// or a manifest spells it (shop.web.views). The graph keys a Python
	// function by its defining module, so it matches that module exactly, or
	// under the root module a manifest-named project prefixes onto its own,
	// and under no other leading segments.
	Module bool
	// Overloads says Function.Name carries no arity: every overload of the
	// name matches, as a C# method group (app.MapGet("/x", Handlers.Get))
	// names them.
	Overloads bool
	// Receiver is set when the function is registered on a value another
	// module declares: Mark then holds only the route, and
	// resolveReceiverRefs fills the rest or drops the reference.
	Receiver receiverRef
	// Class says Function.Name may name a class: the framework gets the class
	// or an instance of it, so its public methods match. Python only.
	Class bool
	// Instance narrows Class to a class: a function of that name is not the
	// handler, its result is. Python only.
	Instance bool
	// Mark is the root kind the handler gets, and the catalog entry that gave it.
	Mark EntryMark
}

// resolveEntryRefs marks the declarations the collected EntryRefs name. A
// reference to a function the graph does not declare, such as a handler
// imported from a dependency, is dropped, except a <module> one, which waits
// in lateModuleMarks for a pass that declares the module later. A declaration keeps the kind a rule
// gave it first. pythonRoots are the root modules the build's project-local
// Python modules are keyed under.
func resolveEntryRefs(graph *CallGraph, pythonRoots []string) {
	refs := resolveReceiverRefs(graph, uniqueEntryRefs(graph.entryRefs), pythonRoots)
	graph.entryRefs, graph.valueOrigins = nil, nil
	if len(refs) == 0 {
		return
	}
	var byPackage map[string][]*FunctionDecl
	refs = expandConstructorRefs(graph, acceptRegistrations(graph, refs))
	for i := range refs {
		ref := &refs[i]
		if decl := lookupEntryRef(graph, ref.Function); decl != nil && !ref.AllExported {
			markEntry(decl, ref.Mark)
			continue
		}
		if !ref.AllExported && !ref.Module && !ref.Overloads {
			if ref.Function.Name == moduleInitMethodName {
				if graph.lateModuleMarks == nil {
					graph.lateModuleMarks = make(map[string]EntryMark)
				}
				if _, ok := graph.lateModuleMarks[ref.Function.String()]; !ok {
					graph.lateModuleMarks[ref.Function.String()] = ref.Mark
				}
			}
			continue
		}
		if byPackage == nil {
			byPackage = make(map[string][]*FunctionDecl)
			for _, decl := range graph.Functions {
				byPackage[decl.ID.Package] = append(byPackage[decl.ID.Package], decl)
			}
		}
		switch {
		case ref.Module:
			markPythonModuleFunction(byPackage, ref, pythonRoots)
			continue
		case ref.Overloads:
			markOverloads(byPackage, ref)
			continue
		}
		markExportedMethods(byPackage, ref)
	}
}

// markExportedMethods marks the exported methods of the type ref names, and,
// for a registered gRPC service, only the ones that belong to its interface.
func markExportedMethods(byPackage map[string][]*FunctionDecl, ref *EntryRef) {
	var inService func(*FunctionDecl) bool
	if ref.Interface != (FunctionID{}) {
		inService = serviceMethodFilter(byPackage[ref.Interface.Package], ref.Interface.Type)
	}
	if names := interfaceMethodNames(byPackage[ref.EmbeddedInterface.Package], ref.EmbeddedInterface.Type); len(names) > 0 {
		inService = func(decl *FunctionDecl) bool { return names[decl.ID.Name] }
	}
	for _, decl := range byPackage[ref.Function.Package] {
		if ref.matchesMethod(decl) && (inService == nil || (decl.OwnerType != goOwnerInterface && inService(decl))) {
			markEntry(decl, ref.Mark)
		}
	}
}

// markOverloads marks every overload of the method ref names.
func markOverloads(byPackage map[string][]*FunctionDecl, ref *EntryRef) {
	for _, decl := range byPackage[ref.Function.Package] {
		if decl.ID.Type == ref.Function.Type && BaseFunctionName(decl.ID.Name) == ref.Function.Name {
			markEntry(decl, ref.Mark)
		}
	}
}

// uniqueEntryRefs drops repeated references. Every file under a manifest
// names the manifest's console scripts, and each reference costs a lookup.
func uniqueEntryRefs(refs []EntryRef) []EntryRef {
	seen := make(map[EntryRef]struct{}, len(refs))
	out := refs[:0:0]
	for i := range refs {
		if _, duplicate := seen[refs[i]]; !duplicate {
			seen[refs[i]] = struct{}{}
			out = append(out, refs[i])
		}
	}
	return out
}

// markPythonModuleFunction marks the function ref names in the Python module
// ref.Function.Package. The graph keys a Python function by its defining
// module, so the spelled module matches directly, or after the root module a
// manifest-named project prefixes onto its own modules (`probe.app.views` for
// `import app.views`). A module nested under other segments (`probe.x.app.views`)
// is a different module and stays unmarked.
func markPythonModuleFunction(byPackage map[string][]*FunctionDecl, ref *EntryRef, roots []string) {
	module := ref.Function.Package
	if module == "" {
		return
	}
	candidates := make([]string, 0, 1+len(roots))
	candidates = append(candidates, module)
	for _, root := range roots {
		candidates = append(candidates, root+"."+module)
	}
	for _, pkg := range candidates {
		for _, decl := range byPackage[pkg] {
			if (decl.ID.Type == "" && decl.ID.Name == ref.Function.Name && !ref.Instance) ||
				(ref.Class && decl.ID.Type == ref.Function.Name && pythonRegisteredMethod(decl.ID.Name, ref.Mark.Framework)) {
				markEntry(decl, ref.Mark)
			}
		}
	}
}

// lookupEntryRef returns the declaration id names, with either receiver form
// for a method.
func lookupEntryRef(graph *CallGraph, id FunctionID) *FunctionDecl {
	if decl := graph.Functions[id.String()]; decl != nil || id.Type == "" {
		return decl
	}
	if strings.HasPrefix(id.Type, "*") {
		id.Type = strings.TrimPrefix(id.Type, "*")
	} else {
		id.Type = "*" + id.Type
	}
	return graph.Functions[id.String()]
}

func (ref *EntryRef) matchesMethod(decl *FunctionDecl) bool {
	if decl.ID.Type == "" {
		return false
	}
	return strings.TrimPrefix(decl.ID.Type, "*") == strings.TrimPrefix(ref.Function.Type, "*") &&
		isExportedName(decl.ID.Name)
}

func markEntry(decl *FunctionDecl, mark EntryMark) {
	if decl != nil && decl.EntryKind == "" {
		decl.EntryKind = mark.Kind
		decl.EntryRule = mark.Rule
		decl.EntryRoute = mark.Route
		decl.EntryFramework = mark.Framework
		decl.EntryHTTP = mark.HTTP
	}
}

func isExportedName(name string) bool {
	for _, r := range name {
		return unicode.IsUpper(r)
	}
	return false
}
