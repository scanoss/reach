// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// nodeBindingSyntax is how JavaScript and TypeScript write names and values.
var nodeBindingSyntax = &bindingSyntax{
	name:       "identifier",
	values:     map[string]bool{"array": true, "object": true, "string": true, "template_string": true},
	containers: map[string]bool{"array": true, "object": true},
	wrappers:   map[string]bool{"as_expression": true, "satisfies_expression": true, "parenthesized_expression": true},
	reads: map[string]func(*bindingCollector, *sitter.Node){
		"variable_declarator":             bindNodeDeclarator,
		"arguments":                       bindNodeArguments,
		"for_in_statement":                bindNodeLoopTarget,
		"catch_clause":                    bindNodeCatchParameter,
		"import_specifier":                (*bindingCollector).declareLastName,
		"namespace_import":                (*bindingCollector).declareLastName,
		"import_clause":                   (*bindingCollector).declareLastName,
		"assignment_expression":           bindNodeAssignment,
		"augmented_assignment_expression": bindNodeAugmentedAssignment,
		"update_expression":               bindNodeUpdate,
		"unary_expression":                bindNodeDelete,
		"call_expression":                 bindNodeCall,
	},
	patterns: map[string]string{
		"identifier": patternName, "shorthand_property_identifier_pattern": patternName,
		"assignment_pattern": "left", "object_assignment_pattern": "left",
		"pair_pattern":       "value",
		"required_parameter": "pattern", "optional_parameter": "pattern",
		"formal_parameters": patternChildren, "object_pattern": patternChildren, "array_pattern": patternChildren,
		"rest_pattern": patternChildren, "parenthesized_expression": patternChildren,
	},
	members: map[string]string{"member_expression": "object", "subscript_expression": "object"},

	scopes: map[string]bool{
		"function_declaration": true, "function_expression": true, "function": true, "arrow_function": true, "method_definition": true,
		"generator_function": true, "generator_function_declaration": true, "class_declaration": true, "class": true,
	},
	scopeName:       "name",
	scopeParameters: []string{"parameters", "parameter"},
	loops:           map[string]bool{"for_statement": true, "while_statement": true, "for_in_statement": true, "do_statement": true},
	branches: map[string]bool{
		"if_statement": true, "else_clause": true, "try_statement": true, "catch_clause": true, "finally_clause": true,
		"switch_statement": true, "switch_case": true, "switch_default": true, "ternary_expression": true,
	},
	calls:         map[string]bool{"call_expression": true, "new_expression": true},
	argumentLists: map[string]bool{"arguments": true},
	nameUses:      map[string]bool{"identifier": true, "shorthand_property_identifier": true},
	mutators: map[string]bool{
		"push": true, "pop": true, "shift": true, "unshift": true, "splice": true, "sort": true, "reverse": true, "fill": true,
		"copyWithin": true, "set": true, "delete": true, "add": true, "clear": true,
	},
}

func bindNodeDeclarator(c *bindingCollector, n *sitter.Node) {
	c.assign(n.ChildByFieldName("name"), n.ChildByFieldName("value"))
}

func bindNodeArguments(c *bindingCollector, n *sitter.Node) {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		c.argumentLiteral(n.NamedChild(i))
	}
}

// bindNodeLoopTarget reads the target of `for (x of xs)` and `for (k in o)`.
func bindNodeLoopTarget(c *bindingCollector, n *sitter.Node) { c.declare(n.ChildByFieldName("left")) }

func bindNodeCatchParameter(c *bindingCollector, n *sitter.Node) {
	c.declare(n.ChildByFieldName("parameter"))
}

// bindNodeAssignment reads `x = v`, which declares nothing.
func bindNodeAssignment(c *bindingCollector, n *sitter.Node) {
	c.reassign(n.ChildByFieldName("left"), n.ChildByFieldName("right"))
}

func bindNodeAugmentedAssignment(c *bindingCollector, n *sitter.Node) {
	c.mutate(n.ChildByFieldName("left"))
}

// bindNodeUpdate reads `x++` and `x--`.
func bindNodeUpdate(c *bindingCollector, n *sitter.Node) { c.mutate(n.ChildByFieldName("argument")) }

// bindNodeDelete reads `delete x.k`, the one unary operator that writes.
func bindNodeDelete(c *bindingCollector, n *sitter.Node) {
	if op := n.ChildByFieldName("operator"); op != nil && op.Content(c.src) == "delete" {
		c.mutate(n.ChildByFieldName("argument"))
	}
}

// bindNodeCall reads a call that changes its receiver (`x.push(v)`) or its
// first argument (`Object.assign(x, v)`).
func bindNodeCall(c *bindingCollector, n *sitter.Node) {
	fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
	if fn == nil {
		return
	}
	object, method := fn.ChildByFieldName("object"), fn.ChildByFieldName("property")
	if object == nil || method == nil || c.methodCall(n, object, method) {
		return
	}
	if object.Content(c.src) == "Object" && method.Content(c.src) == "assign" && args != nil && args.NamedChildCount() > 0 {
		c.mutate(args.NamedChild(0))
	}
}
