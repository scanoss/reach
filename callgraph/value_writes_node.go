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
	unwrap:     unwrapNodeValue,
	reads: map[string]func(*writeCollector, *sitter.Node){
		"variable_declarator":             bindNodeDeclarator,
		"for_in_statement":                bindNodeLoopTarget,
		"catch_clause":                    bindNodeCatchParameter,
		"import_specifier":                (*writeCollector).declareLastName,
		"namespace_import":                (*writeCollector).declareLastName,
		"import_clause":                   (*writeCollector).declareLastName,
		"assignment_expression":           bindNodeWrite,
		"augmented_assignment_expression": bindNodeWrite,
		"update_expression":               bindNodeWrite,
		"unary_expression":                bindNodeWrite,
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
	evalNames:       true,
	scopeName:       "name",
	scopeParameters: []string{"parameters", "parameter"},
	loops:           map[string]bool{"for_statement": true, "while_statement": true, "for_in_statement": true, "do_statement": true},
	// A binary expression is one for its `&&`, `||` and `??`.
	branches: map[string]bool{
		"if_statement": true, "else_clause": true, "try_statement": true, "catch_clause": true, "finally_clause": true,
		"switch_body": true, "ternary_expression": true, "binary_expression": true,
	},
	mutators: map[string]bool{
		"push": true, "pop": true, "shift": true, "unshift": true, "splice": true, "sort": true, "reverse": true, "fill": true,
		"copyWithin": true, "set": true, "delete": true, "add": true, "clear": true,
	},
	arguments: &argumentSyntax{
		calls:         map[string]bool{"call_expression": true, "new_expression": true},
		argumentLists: map[string]bool{"arguments": true},
		nameUses:      map[string]bool{"identifier": true, "shorthand_property_identifier": true},
		skipped:       map[string]bool{"comment": true},
	},
}

// bindNodeDeclarator reads a declarator: `let` and `const` names belong to
// their block, `var` names to their function.
func bindNodeDeclarator(c *writeCollector, n *sitter.Node) {
	scope := nodeEnclosingFunction(n)
	if parent := n.Parent(); parent != nil && parent.Type() == nodeLexicalDeclaration {
		scope = nodeBlockScopeOf(n)
	}
	c.assign(n.ChildByFieldName("name"), n.ChildByFieldName("value"), scope)
}

// bindNodeLoopTarget reads the target `for (const x of xs)` declares; one it
// only assigns is a write (bindNodeWrite).
func bindNodeLoopTarget(c *writeCollector, n *sitter.Node) {
	if n.ChildByFieldName("kind") != nil {
		c.declare(n.ChildByFieldName("left"), n)
	} else {
		bindNodeWrite(c, n)
	}
}

func bindNodeCatchParameter(c *writeCollector, n *sitter.Node) {
	c.declare(n.ChildByFieldName("parameter"), n)
}

// bindNodeWrite reads an expression that writes a name declared elsewhere:
// an assignment, `x += v`, `x++`, `delete x.k`.
func bindNodeWrite(c *writeCollector, n *sitter.Node) {
	target := nodeWriteTarget(n, c.src)
	if n.Type() == nodeAssignmentExpression && c.isName(target) {
		c.reassign(target, n.ChildByFieldName("right"))
		return
	}
	eachNodeWriteLeaf(target, c.mutate)
}

// bindNodeCall reads a call that changes its receiver (`x.push(v)`) or the
// object it is given (`Object.assign(x, v)`).
func bindNodeCall(c *writeCollector, n *sitter.Node) {
	if object := nodeMutatedObject(n, c.src); object != nil {
		c.mutate(nodeMemberRoot(object))
	} else if fn := n.ChildByFieldName("function"); fn != nil {
		c.methodCall(n, fn.ChildByFieldName("object"), fn.ChildByFieldName("property"))
	}
}
