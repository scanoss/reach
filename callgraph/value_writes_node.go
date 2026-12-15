// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/internal/literalcore"
)

// nodeBindingSyntax is how JavaScript and TypeScript write names and values.
var nodeBindingSyntax = &bindingSyntax{
	name:       "identifier",
	values:     map[string]bool{"array": true, "object": true, "string": true, "template_string": true},
	containers: map[string]bool{"array": true, "object": true},
	unwrap:     unwrapNodeValue,
	reads: map[string]func(*writeCollector, *sitter.Node){
		"variable_declarator":   bindNodeDeclarator,
		"for_in_statement":      bindNodeLoopTarget,
		"catch_clause":          bindNodeCatchParameter,
		"import_specifier":      (*writeCollector).declareLastName,
		"namespace_import":      (*writeCollector).declareLastName,
		"import_clause":         (*writeCollector).declareLastName,
		"assignment_expression": bindNodeWrite,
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
	uses: &useSyntax{
		names:         map[string]bool{"identifier": true, "shorthand_property_identifier": true},
		argumentLists: map[string]bool{"arguments": true},
		wrappers: map[string]bool{
			"parenthesized_expression": true, "as_expression": true, "satisfies_expression": true, "non_null_expression": true,
			"type_assertion": true,
		},
		entries:  map[string]bool{"pair": true, "spread_element": true},
		bindings: map[string][2]string{"variable_declarator": {"name", "value"}, "assignment_expression": {"left", "right"}},
		patterns: map[string]bool{"shorthand_property_identifier_pattern": true},
		named:    nodeNamesVariable,
		reads:    nodeReadsOnly,
		flows: map[string][]string{
			"variable_declarator": {"value"}, "assignment_expression": {"right"}, "augmented_assignment_expression": {"right"},
			"member_expression": {"object"}, "subscript_expression": nil, "call_expression": {"function"},
			"new_expression": {"constructor"}, "return_statement": nil, "expression_statement": nil, "await_expression": nil,
			"yield_expression": nil, "ternary_expression": nil, "binary_expression": nil, "sequence_expression": nil,
			"arrow_function": {"body"}, "for_in_statement": {"right"}, "assignment_pattern": {"right"}, "throw_statement": nil,
		},
		immutable: nodeImmutable,
	},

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
	arguments: &argumentSyntax{
		language:  literalcore.JavaScript,
		unpacked:  map[string]bool{"spread_element": true},
		calls:     map[string]bool{"call_expression": true, "new_expression": true},
		arguments: nodeArgumentNodes,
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

// bindNodeWrite reads `x = v` for a name declared elsewhere.
func bindNodeWrite(c *writeCollector, n *sitter.Node) {
	if target := nodeWriteTarget(n, c.src); c.isName(target) {
		c.assignName(writeAssign, target, n.ChildByFieldName("right"), nil)
	}
}

// nodeNamesVariable reports whether identifier n names a variable: not the
// name a module exports or imports it under.
func nodeNamesVariable(_, parent *sitter.Node) bool {
	return parent.Type() != "import_specifier"
}

// nodeReadsOnly lists where a name is read and its value left alone: a
// template, a comparison or arithmetic, a condition.
func nodeReadsOnly(parent, child *sitter.Node, src []byte) bool {
	switch parent.Type() {
	case "template_substitution":
		return true
	case "binary_expression":
		op := parent.ChildByFieldName("operator")
		return op != nil && nodeComparisonOperators[op.Content(src)]
	case nodeUnaryExpression:
		op := parent.ChildByFieldName("operator")
		return op != nil && op.Content(src) != "delete"
	case "if_statement", "while_statement", "do_statement":
		return sameOptionalNode(parent.ChildByFieldName("condition"), child)
	}
	return false
}

// nodeComparisonOperators give a boolean, never one of their operands.
var nodeComparisonOperators = map[string]bool{
	"===": true, "!==": true, "==": true, "!=": true, "<": true, ">": true, "<=": true, ">=": true, "instanceof": true, "in": true,
}

// nodeImmutable reports a string.
func nodeImmutable(value *sitter.Node) bool {
	return value.Type() == "string" || value.Type() == "template_string"
}
