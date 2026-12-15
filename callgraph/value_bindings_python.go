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
		"assignment":    bindPythonAssignment,
		"argument_list": bindPythonArguments,
	},
	patterns: map[string]string{
		"identifier":        patternName,
		"default_parameter": "name", "typed_default_parameter": "name",
		"typed_parameter": patternFirst,
		"parameters":      patternChildren, "lambda_parameters": patternChildren, "pattern_list": patternChildren,
		"tuple_pattern": patternChildren, "list_pattern": patternChildren, "list_splat_pattern": patternChildren,
		"dictionary_splat_pattern": patternChildren, "as_pattern_target": patternChildren, "parenthesized_expression": patternChildren,
	},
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
