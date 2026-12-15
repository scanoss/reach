// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/internal/literalcore"
)

// pythonBindingSyntax is how Python writes names and values.
var pythonBindingSyntax = &bindingSyntax{
	name:       "identifier",
	values:     map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true, "string": true, "concatenated_string": true},
	containers: map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true},
	unwrap:     pythonUnparenthesized,
	reads: map[string]func(*writeCollector, *sitter.Node){
		"assignment":            bindPythonAssignment,
		"for_statement":         bindPythonLoopTarget,
		"as_pattern":            bindPythonAlias,
		"named_expression":      bindPythonNamedExpression,
		"aliased_import":        (*writeCollector).declareLastName,
		"import_statement":      bindPythonImportedModules,
		"import_from_statement": bindPythonImportedModules,
		"wildcard_import":       bindPythonStarImport,
		"case_pattern":          bindPythonCasePattern,
	},
	patterns: map[string]string{
		"identifier":        patternName,
		"default_parameter": "name", "typed_default_parameter": "name",
		"typed_parameter": patternFirst,
		"parameters":      patternChildren, "lambda_parameters": patternChildren, "pattern_list": patternChildren,
		"tuple_pattern": patternChildren, "list_pattern": patternChildren, "list_splat_pattern": patternChildren,
		"dictionary_splat_pattern": patternChildren, "as_pattern_target": patternChildren, "parenthesized_expression": patternChildren,
	},
	interpolations: map[string]bool{"interpolation": true},
	uses: &useSyntax{
		names:         map[string]bool{"identifier": true},
		argumentLists: map[string]bool{"argument_list": true},
		wrappers:      map[string]bool{"parenthesized_expression": true},
		entries:       map[string]bool{"pair": true, "list_splat": true, "dictionary_splat": true, "keyword_argument": true},
		bindings:      map[string][2]string{"assignment": {"left", "right"}},
		outer:         map[string]bool{"global_statement": true, "nonlocal_statement": true},
		unordered: map[string]bool{
			"list_comprehension": true, "set_comprehension": true, "dictionary_comprehension": true, "generator_expression": true,
		},
		named: pythonNamesVariable,
		reads: pythonReadsOnly,
		flows: map[string][]string{
			"assignment": {"right"}, "augmented_assignment": {"right"}, "attribute": {"object"}, "subscript": nil,
			"call": {"function"}, "return_statement": nil, "yield": nil, "expression_statement": nil, "await": nil,
			"boolean_operator": nil, "binary_operator": nil, "conditional_expression": nil, "expression_list": nil, "unary_operator": nil,
			"default_parameter": {"value"}, "typed_default_parameter": {"value"}, "for_statement": {"right"},
			"for_in_clause": {"right"}, "lambda": {"body"}, "with_item": {"value"}, "raise_statement": nil,
		},
		immutable: pythonImmutable,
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
	arguments: &argumentSyntax{
		language:      literalcore.Python,
		unpacked:      map[string]bool{"dictionary_splat": true, "list_splat": true},
		calls:         map[string]bool{"call": true},
		arguments:     pythonArgumentNodes,
		argumentValue: pythonArgumentValue,
	},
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

// bindPythonStarImport reads `from m import *`, which may rebind any name.
func bindPythonStarImport(c *writeCollector, n *sitter.Node) {
	c.rebinds = append(c.rebinds, n.StartByte())
}

// bindPythonCasePattern records the names a whole case pattern captures.
func bindPythonCasePattern(c *writeCollector, n *sitter.Node) {
	if parent := n.Parent(); parent == nil || parent.Type() != "case_clause" {
		return // a pattern inside another one
	}
	var captured pythonLocalSources
	captured.poisonCaptures(n, c.src)
	names := make([]string, 0, len(captured.byName))
	for name := range captured.byName {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		c.writes = append(c.writes, valueWrite{kind: writeDeclare, name: name, node: n, start: n.StartByte(), end: n.EndByte(), scope: c.scopeOf(n)})
	}
}

// pythonNamesVariable reports whether identifier n names a variable: not an
// attribute, a keyword or a part of a module path.
func pythonNamesVariable(n, parent *sitter.Node) bool {
	switch parent.Type() {
	case "attribute":
		return !sameOptionalNode(parent.ChildByFieldName("attribute"), n)
	case "keyword_argument":
		return !sameOptionalNode(parent.ChildByFieldName("name"), n)
	case "dotted_name", "aliased_import", "import_from_statement":
		return false
	}
	return true
}

// pythonReadsOnly lists where a name is read and its value left alone: an
// annotation, a comparison, a condition, an f-string.
func pythonReadsOnly(parent, child *sitter.Node, _ []byte) bool {
	switch parent.Type() {
	case "type", "comparison_operator", "not_operator", "interpolation":
		return true
	case "if_statement", "elif_clause", "while_statement", "assert_statement":
		return sameOptionalNode(parent.ChildByFieldName("condition"), child)
	}
	return false
}

// pythonImmutable reports a string, or a tuple of values no code can change.
func pythonImmutable(value *sitter.Node) bool {
	switch value.Type() {
	case "string", "concatenated_string", "integer", "float", "true", "false", "none":
		return true
	case "tuple":
		for i := 0; i < int(value.NamedChildCount()); i++ {
			if !pythonImmutable(value.NamedChild(i)) {
				return false
			}
		}
		return true
	}
	return false
}

// pythonArgumentValue reads a keyword argument as its value.
func pythonArgumentValue(arg *sitter.Node) *sitter.Node {
	if arg.Type() == "keyword_argument" {
		return arg.ChildByFieldName("value")
	}
	return arg
}

// pythonArgumentNodes are the arguments of a call, comments left out.
func pythonArgumentNodes(call *sitter.Node) []*sitter.Node {
	list := call.ChildByFieldName("arguments")
	if list == nil || list.Type() != "argument_list" {
		return nil
	}
	args := make([]*sitter.Node, 0, list.NamedChildCount())
	for i := 0; i < int(list.NamedChildCount()); i++ {
		if arg := list.NamedChild(i); arg.Type() != "comment" {
			args = append(args, arg)
		}
	}
	return args
}
