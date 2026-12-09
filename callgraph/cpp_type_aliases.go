// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// The type aliases a C++ file declares at namespace or class scope
// (graph-algo-cpp-8): `using A = T;` and `typedef T A;`. A receiver whose
// type is written as an alias is typed as the aliased type, so a call on it
// is a call on that class, a dependency's as well as the project's.

const (
	cppNodeAliasDeclaration = "alias_declaration"
	cppNodeTypeDefinition   = "type_definition"
)

// cppAliasFacts is one type alias: its name under the scope it is declared
// in, and the type it names as written there.
type cppAliasFacts struct {
	name, target, file string
}

// collectCPPAliases lists the type aliases declared under node, outside
// function bodies, named as collectCPPClasses names classes.
func collectCPPAliases(node *sitter.Node, src []byte, scope, filePath string, out *[]cppAliasFacts) {
	switch node.Type() {
	case cppNodeFunctionDefinition:
		return
	case cppNodeAliasDeclaration:
		name, typ := node.ChildByFieldName("name"), node.ChildByFieldName("type")
		if name != nil && typ != nil {
			*out = append(*out, cppAliasFacts{name: cppScoped(scope, name.Content(src)), target: cppCanonicalType(typ.Content(src)), file: filePath})
		}
		return
	case cppNodeTypeDefinition:
		typ := node.ChildByFieldName("type")
		if typ == nil {
			return
		}
		for i := 0; i < int(node.ChildCount()); i++ {
			if node.FieldNameForChild(i) != "declarator" {
				continue
			}
			if name := cppTypedefName(node.Child(i), src); name != "" {
				*out = append(*out, cppAliasFacts{name: cppScoped(scope, name), target: cppCanonicalType(typ.Content(src)), file: filePath})
			}
		}
		return
	}
	nextScope := cppNestedScope(node, src, scope)
	childScope := nextScope
	for i := 0; i < int(node.ChildCount()); i++ {
		child := node.Child(i)
		if next, handled := cppMacroScope(child, src, childScope, nextScope); handled {
			childScope = next
			continue
		}
		collectCPPAliases(child, src, childScope, filePath, out)
	}
}

// cppTypedefName is the name a typedef declarator declares through pointer
// and reference marks, or "" for a function or array type.
func cppTypedefName(n *sitter.Node, src []byte) string {
	for n != nil {
		switch n.Type() {
		case cppNodeTypeIdentifier:
			return n.Content(src)
		case cppNodePointerDeclarator, cppNodeReferenceDeclarator:
			next := n.ChildByFieldName("declarator")
			if next == nil && n.NamedChildCount() > 0 {
				next = n.NamedChild(int(n.NamedChildCount()) - 1)
			}
			n = next
		default:
			return ""
		}
	}
	return ""
}

func cppScoped(scope, name string) string {
	if scope == "" {
		return name
	}
	return scope + "::" + name
}

// cppAlias is a type alias with where its target is looked up.
type cppAlias struct {
	target string
	ctx    cppLookupContext
}

// expandAlias reads a bare type name through the aliases it names, until
// it names a project class or no alias: the type and where it is looked up,
// and whether an alias was read.
func (r *cppResolver) expandAlias(text string, ctx cppLookupContext) (string, cppLookupContext, bool) {
	aliased := false
	for depth := 0; depth < cppHierarchyDepth && text != ""; depth++ {
		if r.resolveClass(text, ctx) != "" {
			break
		}
		var alias *cppAlias
		for _, candidate := range nameCandidates(text, ctx) {
			if a, ok := r.aliases[candidate]; ok {
				alias = &a
				break
			}
		}
		if alias == nil {
			break
		}
		text, ctx, aliased = cppBareType(alias.target), alias.ctx, true
	}
	return text, ctx, aliased
}
