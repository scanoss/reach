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
	unwrap:     unwrapPythonValue,
	reads: map[string]func(*writeCollector, *sitter.Node){
		"assignment":            bindPythonAssignment,
		"for_statement":         bindPythonLoopTarget,
		"for_in_clause":         bindPythonLoopTarget,
		"as_pattern":            bindPythonAlias,
		"named_expression":      bindPythonNamedExpression,
		"aliased_import":        (*writeCollector).declareLastName,
		"import_statement":      bindPythonImportedModules,
		"import_from_statement": bindPythonImportedModules,
	},
	patterns: map[string]string{
		"identifier":        patternName,
		"default_parameter": "name", "typed_default_parameter": "name",
		"typed_parameter": patternFirst,
		"parameters":      patternChildren, "lambda_parameters": patternChildren, "pattern_list": patternChildren,
		"tuple_pattern": patternChildren, "list_pattern": patternChildren, "list_splat_pattern": patternChildren,
		"dictionary_splat_pattern": patternChildren, "as_pattern_target": patternChildren, "parenthesized_expression": patternChildren,
	},

	scopes:          map[string]bool{"function_definition": true, "lambda": true, "class_definition": true},
	closed:          map[string]bool{"class_definition": true},
	scopeName:       "name",
	scopeParameters: []string{"parameters"},
	loops:           map[string]bool{"for_statement": true, "while_statement": true},
	branches: map[string]bool{
		"if_statement": true, "elif_clause": true, "else_clause": true, "try_statement": true, "except_clause": true, "finally_clause": true,
		"case_clause": true, "conditional_expression": true, "boolean_operator": true,
	},
}

func unwrapPythonValue(n *sitter.Node) *sitter.Node {
	for n != nil && n.Type() == "parenthesized_expression" && n.NamedChildCount() > 0 {
		n = n.NamedChild(0)
	}
	return n
}

// bindPythonAssignment reads `x = v`; a bare annotation `x: T` binds nothing.
func bindPythonAssignment(c *writeCollector, n *sitter.Node) {
	if right := n.ChildByFieldName("right"); right != nil {
		c.assign(n.ChildByFieldName("left"), right, c.scopeOf(n))
	}
}

func bindPythonLoopTarget(c *writeCollector, n *sitter.Node) {
	c.declare(n.ChildByFieldName("left"), c.scopeOf(n))
}

// bindPythonAlias reads `with f() as x` and `except E as x`.
func bindPythonAlias(c *writeCollector, n *sitter.Node) {
	c.declare(n.ChildByFieldName("alias"), c.scopeOf(n))
}

// bindPythonNamedExpression reads `(x := v)`: x holds something that is not kept.
func bindPythonNamedExpression(c *writeCollector, n *sitter.Node) {
	c.declare(n.ChildByFieldName("name"), c.scopeOf(n))
}

// bindPythonImportedModules records the first name of each module an import names.
func bindPythonImportedModules(c *writeCollector, n *sitter.Node) {
	for i := 0; i < int(n.ChildCount()); i++ {
		child := n.Child(i)
		if child.Type() == "dotted_name" && child.NamedChildCount() > 0 && n.FieldNameForChild(i) == "name" {
			c.declare(child.NamedChild(0), c.scopeOf(n))
		}
	}
}
