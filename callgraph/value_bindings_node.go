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
		"variable_declarator": bindNodeDeclarator,
		"arguments":           bindNodeArguments,
	},
	patterns: map[string]string{
		"identifier": patternName, "shorthand_property_identifier_pattern": patternName,
		"assignment_pattern": "left", "object_assignment_pattern": "left",
		"pair_pattern":       "value",
		"required_parameter": "pattern", "optional_parameter": "pattern",
		"formal_parameters": patternChildren, "object_pattern": patternChildren, "array_pattern": patternChildren,
		"rest_pattern": patternChildren, "parenthesized_expression": patternChildren,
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
