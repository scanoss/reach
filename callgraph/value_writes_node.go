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
		"variable_declarator": bindNodeDeclarator,
		"for_in_statement":    bindNodeLoopTarget,
		"catch_clause":        bindNodeCatchParameter,
		"import_specifier":    (*writeCollector).declareLastName,
		"namespace_import":    (*writeCollector).declareLastName,
		"import_clause":       (*writeCollector).declareLastName,
	},
	patterns: map[string]string{
		"identifier": patternName, "shorthand_property_identifier_pattern": patternName,
		"assignment_pattern": "left", "object_assignment_pattern": "left",
		"pair_pattern":       "value",
		"required_parameter": "pattern", "optional_parameter": "pattern",
		"formal_parameters": patternChildren, "object_pattern": patternChildren, "array_pattern": patternChildren,
		"rest_pattern": patternChildren, "parenthesized_expression": patternChildren,
	},
	interpolations: map[string]bool{"template_substitution": true},

	scopes: map[string]bool{
		"function_declaration": true, "function_expression": true, "function": true, "arrow_function": true, "method_definition": true,
		"generator_function": true, "generator_function_declaration": true, "class_declaration": true, "class": true,
	},
	scopeName:       "name",
	scopeParameters: []string{"parameters", "parameter"},
	loops:           map[string]bool{"for_statement": true, "while_statement": true, "for_in_statement": true, "do_statement": true},
	// A binary expression is one for its `&&`, `||` and `??`.
	branches: map[string]bool{
		"if_statement": true, "else_clause": true, "try_statement": true, "catch_clause": true, "finally_clause": true,
		"switch_body": true, "ternary_expression": true, "binary_expression": true,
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

// bindNodeLoopTarget reads the target `for (const x of xs)` declares.
func bindNodeLoopTarget(c *writeCollector, n *sitter.Node) {
	if n.ChildByFieldName("kind") != nil {
		c.declare(n.ChildByFieldName("left"), n)
	}
}

func bindNodeCatchParameter(c *writeCollector, n *sitter.Node) {
	c.declare(n.ChildByFieldName("parameter"), n)
}
