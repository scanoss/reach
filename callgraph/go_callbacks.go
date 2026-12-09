// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// goCallbackAPIs lists the standard and well-known library APIs that call a
// function argument, keyed by the package path and the function or method
// name. A method is keyed by the package of the value it is called on
// (sync.Once.Do is "sync.Do"): a value of that package with that method is
// the one type that declares it.
var goCallbackAPIs = map[string]callbackAPI{
	"sort.Slice":                       positional(1),
	"sort.SliceStable":                 positional(1),
	"sort.Search":                      positional(1),
	"slices.SortFunc":                  positional(1),
	"slices.SortStableFunc":            positional(1),
	"slices.IndexFunc":                 positional(1),
	"slices.ContainsFunc":              positional(1),
	"time.AfterFunc":                   positional(1),
	"context.AfterFunc":                positional(1),
	"runtime.SetFinalizer":             positional(1),
	"sync.OnceFunc":                    positional(0),
	"sync.Do":                          positional(0),
	"path/filepath.Walk":               positional(1),
	"path/filepath.WalkDir":            positional(1),
	"io/fs.WalkDir":                    positional(2),
	"golang.org/x/sync/errgroup.Go":    positional(0),
	"golang.org/x/sync/errgroup.TryGo": positional(0),
}

// callbackReferences gives each function that passes a function as an
// argument a reference edge to it: the callee holds the value only to call it,
// now (sort.Slice) or later (a hook list, gnark's `Compiler().Defer(c.commit)`),
// so the function is as reachable as the code that hands it over. The catalog
// (goCallbackAPIs) names the APIs whose own code no graph holds; any other call
// gets the same edge for each argument that names a function: a bare function
// name, `pkg.Func` of an imported package, or a method value `x.M` on a value
// of a type the package declares. `go fn()` and `defer fn()` are calls
// already, and a function literal argument is part of its enclosing function.
// A variable or a call result gets no edge.
func (s *goEntryScope) callbackReferences(root *sitter.Node, packagePath string) {
	var walk func(node *sitter.Node)
	walk = func(node *sitter.Node) {
		if node.Type() == goNodeCallExpression {
			s.callbackReference(node, packagePath)
			s.valueReferences(node, packagePath)
		}
		for i := 0; i < int(node.NamedChildCount()); i++ {
			walk(node.NamedChild(i))
		}
	}
	walk(root)
}

// goCallbackAPINames holds the function and method names of goCallbackAPIs,
// so a call naming anything else is skipped before its operand is resolved.
var goCallbackAPINames = func() map[string]bool {
	names := make(map[string]bool, len(goCallbackAPIs))
	for key := range goCallbackAPIs {
		names[key[strings.LastIndex(key, ".")+1:]] = true
	}
	return names
}()

// callbackSelector splits a call written x.Name(args) whose Name is one of
// goCallbackAPINames.
func (s *goEntryScope) callbackSelector(call *sitter.Node) (operand, field, args *sitter.Node, ok bool) {
	function := call.ChildByFieldName(goFieldFunction)
	args = call.ChildByFieldName("arguments")
	if function == nil || args == nil || function.Type() != goNodeSelectorExpression {
		return nil, nil, nil, false
	}
	operand = function.ChildByFieldName(goFieldOperand)
	field = function.ChildByFieldName(goFieldField)
	if operand == nil || field == nil || !goCallbackAPINames[field.Content(s.src)] {
		return nil, nil, nil, false
	}
	return operand, field, args, true
}

func (s *goEntryScope) callbackReference(call *sitter.Node, packagePath string) {
	operand, field, args, ok := s.callbackSelector(call)
	if !ok {
		return
	}
	var pkg string
	if imported, ok := s.analysis.Imports[operand.Content(s.src)]; ok && operand.Type() == goNodeIdentifier && !s.shadowed(operand) {
		pkg = imported
	} else {
		pkg = s.origin(operand, 0).pkg
	}
	api, ok := goCallbackAPIs[pkg+"."+field.Content(s.src)]
	if pkg == "" || !ok {
		return
	}
	s.referenceArguments(call, args, packagePath, func(i int) bool { return positionTaken(api, i) })
}

// valueReferences adds a reference edge for each argument of a call that
// names a function (see callbackReferences); the catalog's APIs are left to
// callbackReference. A handler registration (http.HandleFunc("/x", h), also
// the http.HandlerFunc(h) wrapped in one) is left to registeredHandlers: the
// framework calls h, which is an entry point, so the registrar gets no edge.
func (s *goEntryScope) valueReferences(call *sitter.Node, packagePath string) {
	if _, _, _, ok := s.callbackSelector(call); ok {
		return
	}
	if s.inRegistration(call) {
		return
	}
	if args := call.ChildByFieldName("arguments"); args != nil && args.NamedChildCount() > 0 {
		s.referenceArguments(call, args, packagePath, func(int) bool { return true })
	}
}

// referenceArguments gives the function whose body holds call a reference
// edge to each function the arguments at the taken positions name.
func (s *goEntryScope) referenceArguments(call, args *sitter.Node, packagePath string, taken func(int) bool) {
	registrar := s.enclosingDecl(call)
	if registrar == nil {
		return
	}
	site := FunctionCall{
		FilePath: registrar.FilePath,
		Line:     int(call.StartPoint().Row) + 1,
		StartCol: int(call.StartPoint().Column) + 1,
		EndCol:   int(call.EndPoint().Column) + 1,
		EndLine:  int(call.EndPoint().Row) + 1,
	}
	var conversion FunctionID
	if args.NamedChildCount() == 1 {
		conversion = s.conversionCandidate(call, packagePath)
	}
	for i := 0; i < int(args.NamedChildCount()); i++ {
		if !taken(i) {
			continue
		}
		arg := args.NamedChild(i)
		if target, ok := s.callbackTarget(arg, packagePath); ok {
			ref := callbackReference(&site, target, arg.Content(s.src))
			ref.goConversion = conversion
			registrar.ImplicitCalls = appendCallbackReference(registrar.ImplicitCalls, ref)
		}
	}
}

// conversionCandidate is the operation of a one-argument call written `T(x)`
// or `pkg.T(x)`, as a function key, or the zero FunctionID for any other
// callee. Whether it names a type (a conversion) or a function is known only
// once the module's declarations are: indexCallbackReference decides.
func (s *goEntryScope) conversionCandidate(call *sitter.Node, packagePath string) FunctionID {
	function := call.ChildByFieldName(goFieldFunction)
	if function == nil {
		return FunctionID{}
	}
	switch function.Type() {
	case goNodeIdentifier:
		if s.shadowed(function) {
			return FunctionID{}
		}
		return FunctionID{Package: packagePath, Name: function.Content(s.src)}
	case goNodeSelectorExpression:
		operand := function.ChildByFieldName(goFieldOperand)
		field := function.ChildByFieldName(goFieldField)
		if operand == nil || field == nil || operand.Type() != goNodeIdentifier || s.shadowed(operand) {
			return FunctionID{}
		}
		if imported, ok := s.analysis.Imports[operand.Content(s.src)]; ok {
			return FunctionID{Package: imported, Name: field.Content(s.src)}
		}
	}
	return FunctionID{}
}

func positionTaken(api callbackAPI, position int) bool {
	for _, p := range api.positions {
		if p == position {
			return true
		}
	}
	return false
}

// enclosingDecl is the declaration of the function or method whose body holds
// node, or nil at package level.
func (s *goEntryScope) enclosingDecl(node *sitter.Node) *FunctionDecl {
	for scope := node.Parent(); scope != nil; scope = scope.Parent() {
		if scope.Type() != goNodeFunctionDecl && scope.Type() != goNodeMethodDecl {
			continue
		}
		line := int(scope.StartPoint().Row) + 1
		for i := range s.analysis.Functions {
			if decl := &s.analysis.Functions[i]; decl.StartLine == line && decl.EndLine == int(scope.EndPoint().Row)+1 {
				return decl
			}
		}
		return nil
	}
	return nil
}

// callbackTarget resolves a callback argument to the function it names.
func (s *goEntryScope) callbackTarget(arg *sitter.Node, packagePath string) (FunctionID, bool) {
	switch arg.Type() {
	case goNodeIdentifier:
		if s.shadowed(arg) {
			return FunctionID{}, false
		}
		return FunctionID{Package: packagePath, Name: arg.Content(s.src)}, true
	case goNodeSelectorExpression:
		operand := arg.ChildByFieldName(goFieldOperand)
		field := arg.ChildByFieldName(goFieldField)
		if operand == nil || field == nil {
			return FunctionID{}, false
		}
		if operand.Type() == goNodeIdentifier && !s.shadowed(operand) {
			if imported, ok := s.analysis.Imports[operand.Content(s.src)]; ok {
				return FunctionID{Package: imported, Name: field.Content(s.src)}, true
			}
		}
		// A method value on a value of a type the package declares; the
		// builder spells the receiver as the method is declared, T or *T.
		if owner := s.origin(operand, 0); owner.localType != "" {
			return FunctionID{Package: packagePath, Type: owner.localType, Name: field.Content(s.src)}, true
		}
	}
	return FunctionID{}, false
}

// assignedHandlerFields records the handlers a statement assigns to the
// handler fields of a catalog struct: cmd.RunE = run, the assignment form of
// &cobra.Command{RunE: run}.
func (s *goEntryScope) assignedHandlerFields(assign *sitter.Node, packagePath string) {
	left := assign.ChildByFieldName(goFieldLeft)
	right := assign.ChildByFieldName(goFieldRight)
	if left == nil || right == nil {
		return
	}
	entries := entryCatalog().Entries(entryLanguageGo, entrypoints.ShapeHandlerField)
	for i := 0; i < int(left.NamedChildCount()); i++ {
		target := left.NamedChild(i)
		value := goListElement(right, i)
		if target.Type() != goNodeSelectorExpression || value == nil {
			continue
		}
		owner := s.origin(target.ChildByFieldName(goFieldOperand), 0)
		field := target.ChildByFieldName(goFieldField)
		if field == nil || owner.pkg == "" || owner.typeName == "" {
			continue
		}
		for j := range entries {
			if entry := &entries[j]; entry.Covers(owner.pkg) && entry.HasType(owner.typeName) && entry.HasName(field.Content(s.src)) {
				s.analysis.EntryRefs = s.appendHandlerRef(s.analysis.EntryRefs, value, packagePath, catalogEntryMark(entry))
			}
		}
	}
}

// inRegistration reports whether call is a catalog registration call, or a
// one-argument call or conversion passed directly as an argument of one.
func (s *goEntryScope) inRegistration(call *sitter.Node) bool {
	if _, ok := s.registration(call); ok {
		return true
	}
	args := call.Parent()
	if args == nil || args.Type() != "argument_list" {
		return false
	}
	outer := args.Parent()
	if outer == nil || outer.Type() != goNodeCallExpression {
		return false
	}
	_, ok := s.registration(outer)
	return ok
}
