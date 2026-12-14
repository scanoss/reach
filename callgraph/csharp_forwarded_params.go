// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import sitter "github.com/smacker/go-tree-sitter"

// C# declarations are keyed by fixed arity. A wrapper can explicitly pass
// its final params array to another overload in normal (unexpanded) form.
// Keep the arguments intact for data flow and adjust only the method key.
// Restrict the lookup to a bare call that makes up the whole wrapper body:
// no local function, alternate receiver or nested scope can hide the name.
func csharpForwardsParams(invocation, function *sitter.Node, src []byte, call *FunctionCall) bool {
	args := call.Arguments
	if len(args) == 0 || function.Type() == csharpNodeMemberAccess || invocation.HasError() {
		return false
	}
	body := invocation.Parent()
	if body == nil {
		return false
	}
	switch body.Type() {
	case "return_statement", "expression_statement":
		body = body.Parent()
		if body == nil || body.Type() != csharpNodeBlock || body.NamedChildCount() != 1 {
			return false
		}
	case csharpNodeArrowClause:
	default:
		return false
	}
	wrapper := body.Parent()
	if wrapper == nil || wrapper.Type() != csharpNodeMethod || csharpFunctionName(wrapper, src) != call.Callee.Name {
		return false
	}
	list := wrapper.ChildByFieldName("parameters")
	arrayType, name := csharpParamsArray(list, src)
	if name == "" || name != args[len(args)-1] || !csharpHasModifier(wrapper, src, "static") {
		return false
	}
	members := wrapper.Parent()
	if members == nil || members.Type() != "declaration_list" {
		return false
	}
	owner := members.Parent()
	if owner == nil || owner.Type() != csharpNodeClass || csharpHasModifier(owner, src, "partial") || !csharpHasModifier(owner, src, "static") {
		return false
	}
	// A normal-form candidate needs all the fixed arguments plus the array.
	// An ordinary overload at the written arity wins the existing lookup.
	// Methods sharing the prospective key would merge their bodies, so refuse
	// that key as well, even when only one overload has matching type arguments.
	fixed := len(args) - 1
	typeArgs := csharpChildByType(function, "type_argument_list")
	var found, conflict bool
	csharpWalkTypeBody(members, func(method *sitter.Node) {
		if conflict || method.Type() != csharpNodeMethod || csharpFunctionName(method, src) != call.Callee.Name {
			return
		}
		params := method.ChildByFieldName("parameters")
		if params == nil || params.HasError() {
			conflict = true
			return
		}
		count := 0
		for i := 0; i < int(params.NamedChildCount()); i++ {
			if params.NamedChild(i).Type() == "parameter" {
				count++
			}
		}
		if count > fixed {
			conflict = true
			return
		}
		generics := method.ChildByFieldName("type_parameters")
		sameTypes := generics == nil && typeArgs == nil || generics != nil && typeArgs != nil && generics.NamedChildCount() == typeArgs.NamedChildCount()
		typ, _ := csharpParamsArray(params, src)
		if count < fixed {
			// A generic and a non-generic wrapper can share the same
			// fixed signature. Both require expansion for this many arguments.
			if typ != "" && (sameTypes || typeArgs == nil) && params.Content(src) != list.Content(src) {
				conflict = true
			}
			return
		}
		if found || sameSyntaxNode(wrapper, method) || !sameTypes || typ != arrayType || !csharpHasModifier(method, src, "static") {
			conflict = true
			return
		}
		// Check the fixed parameters that the wrapper forwards by name.
		// An unrelated overload can have the same array and arity.
		_, sourceTypes := csharpParameters(list, src)
		target, _ := csharpParameters(params, src)
		for i, parameter := range target {
			if t := sourceTypes[args[i]]; t != "" && t != parameter.Type {
				conflict = true
				return
			}
		}
		found = true
	})
	return found && !conflict
}

// The grammar puts params, its array type and name directly under the
// parameter list, alongside the ordinary parameter nodes.
func csharpParamsArray(list *sitter.Node, src []byte) (string, string) {
	if list == nil || list.HasError() || csharpChildByType(list, "params") == nil {
		return "", ""
	}
	typ, name := list.ChildByFieldName("type"), list.ChildByFieldName("name")
	if typ == nil || typ.Type() != "array_type" || name == nil || name.Type() != csharpNodeIdentifier {
		return "", ""
	}
	return typ.Content(src), name.Content(src)
}
