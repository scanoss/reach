// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// pythonBindingSyntax is how Python writes names and values.
var pythonBindingSyntax = &bindingSyntax{
	name:       "identifier",
	values:     map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true, "string": true, "concatenated_string": true},
	containers: map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true},
	wrappers:   map[string]bool{"parenthesized_expression": true},
	reads: map[string]func(*bindingCollector, *sitter.Node){
		"assignment":            bindPythonAssignment,
		"argument_list":         bindPythonArguments,
		"for_statement":         bindPythonLoopTarget,
		"for_in_clause":         bindPythonLoopTarget,
		"as_pattern":            bindPythonAlias,
		"named_expression":      bindPythonNamedExpression,
		"aliased_import":        (*bindingCollector).declareLastName,
		"import_statement":      bindPythonImportedModules,
		"import_from_statement": bindPythonImportedModules,
		"augmented_assignment":  bindPythonAugmentedAssignment,
		"delete_statement":      bindPythonDelete,
		"global_statement":      bindPythonOuterNames,
		"nonlocal_statement":    bindPythonOuterNames,
		"call":                  bindPythonCall,
	},
	patterns: map[string]string{
		"identifier":        patternName,
		"default_parameter": "name", "typed_default_parameter": "name",
		"typed_parameter": patternFirst,
		"parameters":      patternChildren, "lambda_parameters": patternChildren, "pattern_list": patternChildren,
		"tuple_pattern": patternChildren, "list_pattern": patternChildren, "list_splat_pattern": patternChildren,
		"dictionary_splat_pattern": patternChildren, "as_pattern_target": patternChildren, "parenthesized_expression": patternChildren,
	},
	members: map[string]string{"attribute": "object", "subscript": "value"},

	scopes:          map[string]bool{"function_definition": true, "lambda": true, "class_definition": true},
	scopeName:       "name",
	scopeParameters: []string{"parameters"},
	loops:           map[string]bool{"for_statement": true, "while_statement": true},
	branches: map[string]bool{
		"if_statement": true, "elif_clause": true, "else_clause": true, "try_statement": true, "except_clause": true, "finally_clause": true,
		"match_statement": true, "case_clause": true, "conditional_expression": true,
	},
	calls:         map[string]bool{"call": true},
	argumentLists: map[string]bool{"argument_list": true},
	nameUses:      map[string]bool{"identifier": true},
	argumentValue: bindPythonArgumentValue,
	mutators: map[string]bool{
		"append": true, "extend": true, "insert": true, "update": true, "setdefault": true, "pop": true, "popitem": true, "remove": true,
		"clear": true, "add": true, "discard": true, "sort": true, "reverse": true,
	},
}

// bindPythonArgumentValue reads a keyword argument as its value.
func bindPythonArgumentValue(arg *sitter.Node) *sitter.Node {
	if arg.Type() == "keyword_argument" {
		return arg.ChildByFieldName("value")
	}
	return arg
}

func bindPythonAssignment(c *bindingCollector, n *sitter.Node) {
	c.assign(n.ChildByFieldName("left"), n.ChildByFieldName("right"))
}

// bindPythonArguments reads a call's arguments, a keyword argument as its value.
func bindPythonArguments(c *bindingCollector, n *sitter.Node) {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		arg := n.NamedChild(i)
		if arg.Type() == "keyword_argument" {
			arg = arg.ChildByFieldName("value")
		}
		c.argumentLiteral(arg)
	}
}

func bindPythonLoopTarget(c *bindingCollector, n *sitter.Node) { c.declare(n.ChildByFieldName("left")) }

// bindPythonAlias reads `with f() as x` and `except E as x`.
func bindPythonAlias(c *bindingCollector, n *sitter.Node) { c.declare(n.ChildByFieldName("alias")) }

// bindPythonNamedExpression reads `(x := v)`: x holds something that is not kept.
func bindPythonNamedExpression(c *bindingCollector, n *sitter.Node) {
	c.assign(n.ChildByFieldName("name"), nil)
}

// bindPythonImportedModules records the first name of each module an import names.
func bindPythonImportedModules(c *bindingCollector, n *sitter.Node) {
	for i := 0; i < int(n.ChildCount()); i++ {
		child := n.Child(i)
		if child.Type() == "dotted_name" && child.NamedChildCount() > 0 && n.FieldNameForChild(i) == "name" {
			c.add(child.NamedChild(0), "", child)
		}
	}
}

func bindPythonAugmentedAssignment(c *bindingCollector, n *sitter.Node) {
	c.mutate(n.ChildByFieldName("left"))
}

func bindPythonDelete(c *bindingCollector, n *sitter.Node) {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		c.mutate(n.NamedChild(i))
	}
}

// bindPythonOuterNames reads `global x` and `nonlocal x`.
func bindPythonOuterNames(c *bindingCollector, n *sitter.Node) {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if id := n.NamedChild(i); c.isName(id) {
			c.add(id, ValueOuter, id)
		}
	}
}

func bindPythonCall(c *bindingCollector, n *sitter.Node) {
	if fn := n.ChildByFieldName("function"); fn != nil {
		c.methodCall(n, fn.ChildByFieldName("object"), fn.ChildByFieldName("attribute"))
	}
}
