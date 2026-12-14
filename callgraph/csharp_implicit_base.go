// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import sitter "github.com/smacker/go-tree-sitter"

// csharpImplicitBaseCall is the call of the base class's parameterless
// constructor that C# makes for an instance constructor written without
// `: base(..)` or `: this(..)`. The parser knows the base only by the name the
// class's first base_list entry writes, which may be an interface or a type
// outside the graph, so the graph keeps the call only where that name settles
// on a declared constructor (keepDeclaredCSharpBaseCalls).
func csharpImplicitBaseCall(ctor *sitter.Node, src []byte, filePath, namespace string, analysis *FileAnalysis) *FunctionCall {
	if csharpChildByType(ctor, "constructor_initializer") != nil || csharpHasModifier(ctor, src, "static") {
		return nil
	}
	owner := ctor.Parent()
	for owner != nil && !csharpIsTypeDeclaration(owner.Type()) {
		owner = owner.Parent()
	}
	// A struct's base list names only interfaces: no constructor chains.
	if owner == nil || (owner.Type() != csharpNodeClass && owner.Type() != csharpNodeRecord) {
		return nil
	}
	base := csharpFirstBase(owner, src)
	name := ctor.ChildByFieldName("name")
	if base == "" || name == nil {
		return nil
	}
	pkg, typ := csharpOwner(base, namespace, analysis)
	return &FunctionCall{
		Callee:             FunctionID{Package: pkg, Type: typ, Name: csharpMethodWithArity(constructorMethodName, 0)},
		FilePath:           filePath,
		Line:               int(name.StartPoint().Row) + 1,
		StartCol:           int(name.StartPoint().Column) + 1,
		EndCol:             int(name.EndPoint().Column) + 1,
		StaticReceiver:     true,
		csharpImplicitBase: true,
	}
}

func csharpIsTypeDeclaration(kind string) bool {
	switch kind {
	case csharpNodeClass, csharpNodeStruct, csharpNodeInterface, csharpNodeRecord, csharpNodeRecordStruct:
		return true
	}
	return false
}

// csharpFirstBase is the type a class's first base_list entry names, the only
// entry that can be its base class. An entry passing arguments to a record's
// primary constructor is not read: its constructors chain explicitly.
func csharpFirstBase(class *sitter.Node, src []byte) string {
	list := csharpChildByType(class, "base_list")
	if list == nil || list.NamedChildCount() == 0 {
		return ""
	}
	switch first := list.NamedChild(0); first.Type() {
	case csharpNodeIdentifier, csharpNodeQualifiedName, csharpNodeGenericName:
		return csharpTypeName(first, src)
	}
	return ""
}

// keepDeclaredCSharpBaseCalls drops each implicit base constructor call that,
// once guessed owners are settled, does not reach an instance constructor the
// graph declares: a base outside the graph, an interface, a class without a
// declared parameterless constructor, or a name no candidate settled.
func keepDeclaredCSharpBaseCalls(graph *CallGraph) {
	for _, fn := range graph.Functions {
		kept := fn.Calls[:0]
		for _, call := range fn.Calls {
			if call.csharpImplicitBase {
				target := graph.Functions[call.Callee.String()]
				if target == nil || target.FunctionType != "constructor" || target.Static {
					continue
				}
			}
			kept = append(kept, call)
		}
		fn.Calls = kept
	}
}
