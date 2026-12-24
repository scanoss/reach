// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package codeform

import (
	"bytes"
	"errors"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/csharp"
	"github.com/smacker/go-tree-sitter/java"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/ruby"
	"github.com/smacker/go-tree-sitter/rust"
	"github.com/smacker/go-tree-sitter/typescript/tsx"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// The languages here take their tokens from the leaves of the syntax tree, not
// from tokens(), which reads C-like source: what is a comment, a string or a
// regular expression differs in each. Two things are read as layout besides
// comments, because formatters rewrite them: the quotes of a string, and a
// comma or semicolon before a closing bracket (in JavaScript, any semicolon).
//
// A function inside another is a function of its own, and not part of the outer
// one: a JavaScript module is often one function that holds all the others.

// ErrMinified is a JavaScript file a minifier wrote. Its names are gone, so it
// cannot be compared, and finding no copy in it says nothing.
var ErrMinified = errors.New("codeform: minified source")

// minifiedLine is the average length of a line from which a file is minified.
const minifiedLine = 300

func set(types ...string) map[string]bool {
	out := make(map[string]bool, len(types))
	for _, t := range types {
		out[t] = true
	}
	return out
}

var (
	jsFunctions = set("function_declaration", "generator_function_declaration", "method_definition", "function", "function_expression", "generator_function", "arrow_function")
	jsStrings   = set("string", "template_string", "regex")
	// What TypeScript adds to a function and its compiler removes, so that a
	// fix to the source is found in the published JavaScript.
	tsTypes = set("comment", "type_annotation", "type_parameters", "type_arguments", "accessibility_modifier", "override_modifier", "readonly", "type_predicate_annotation", "asserts_annotation")

	treeGrammars = map[string]grammar{
		".java": {language: java.GetLanguage(), functions: set("method_declaration", "constructor_declaration", "compact_constructor_declaration"),
			whole: set("string_literal", "text_block", "character_literal"), skip: set("line_comment", "block_comment", "comment")},
		".py": {language: python.GetLanguage(), functions: set("function_definition"),
			whole: set("string"), skip: set("comment")},
		".rs": {language: rust.GetLanguage(), functions: set("function_item"),
			whole: set("string_literal", "raw_string_literal", "char_literal"), skip: set("line_comment", "block_comment")},
		".rb": {language: ruby.GetLanguage(), functions: set("method", "singleton_method"),
			whole: set("string", "regex", "heredoc_body", "string_array", "symbol_array", "delimited_symbol", "subshell"), skip: set("comment")},
		".cs": {language: csharp.GetLanguage(), functions: set("method_declaration", "constructor_declaration", "local_function_statement", "operator_declaration", "accessor_declaration"),
			whole: set("string_literal", "verbatim_string_literal", "raw_string_literal", "interpolated_string_expression", "character_literal"), skip: set("comment")},
		".js":  {language: javascript.GetLanguage(), functions: jsFunctions, whole: jsStrings, skip: set("comment"), script: true},
		".ts":  {language: typescript.GetLanguage(), functions: jsFunctions, whole: jsStrings, skip: tsTypes, script: true},
		".tsx": {language: tsx.GetLanguage(), functions: jsFunctions, whole: jsStrings, skip: tsTypes, script: true},
	}
	sameGrammar = map[string]string{".jsx": ".js", ".mjs": ".js", ".cjs": ".js", ".mts": ".ts", ".cts": ".ts"}
)

func minified(src []byte) bool {
	return len(src) > 4096 && len(src)/(bytes.Count(src, []byte("\n"))+1) > minifiedLine
}

// treeFunctions reads the functions with a name and a body under root.
func (g grammar) treeFunctions(root *sitter.Node, src []byte) []Function {
	var out []Function
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if rustTest(n, src) {
			return
		}
		if name := g.name(n, src); name != "" {
			if t := g.leaves(n, src); len(t) >= minTokens {
				out = append(out, Function{Name: name, StartLine: int(n.StartPoint().Row) + 1, EndLine: int(n.EndPoint().Row) + 1, runs: runsOf(t)})
			}
		}
		for i := range int(n.NamedChildCount()) {
			walk(n.NamedChild(i))
		}
	}
	walk(root)
	return out
}

// name is the name of the function n is, "" when it is not one, has no body or
// has no name. A JavaScript function without a name of its own has that of
// what it is assigned to.
func (g grammar) name(n *sitter.Node, src []byte) string {
	if !g.functions[n.Type()] || n.Type() != "method" && n.Type() != "singleton_method" && n.ChildByFieldName("body") == nil {
		return ""
	}
	if name := n.ChildByFieldName("name"); name != nil {
		return strings.Trim(name.Content(src), `"'[]`)
	}
	parent := n.Parent()
	if !g.script || parent == nil {
		return ""
	}
	field := map[string]string{"variable_declarator": "name", "assignment_expression": "left", "pair": "key", "field_definition": "property", "public_field_definition": "name"}[parent.Type()]
	target := parent.ChildByFieldName(field)
	if parent.Type() == "export_statement" {
		return "default"
	}
	if field == "" || target == nil || target.Equal(n) {
		return ""
	}
	if property := target.ChildByFieldName("property"); property != nil {
		target = property
	}
	switch target.Type() {
	case "identifier", "property_identifier", "private_property_identifier", "string":
		return strings.Trim(target.Content(src), `"'`)
	}
	return ""
}

// leaves are the tokens of the function fn, without those of the functions
// inside it.
func (g grammar) leaves(fn *sitter.Node, src []byte) [][]byte {
	var out [][]byte
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if g.skip[n.Type()] || !n.Equal(fn) && g.name(n, src) != "" || docstring(n) {
			return
		}
		count := int(n.ChildCount())
		if count > 0 && !g.whole[n.Type()] {
			for i := range count {
				walk(n.Child(i))
			}
			return
		}
		tok := n.Content(src)
		switch {
		case strings.TrimSpace(tok) == "", g.script && tok == ";":
			return
		case tok == ")" || tok == "]" || tok == "}":
			if last := len(out) - 1; last >= 0 && (string(out[last]) == "," || string(out[last]) == ";") {
				out = out[:last]
			}
		case len(tok) >= 2 && tok[0] == '\'' && tok[len(tok)-1] == '\'' && g.whole[n.Type()]:
			tok = `"` + tok[1:len(tok)-1] + `"`
		}
		out = append(out, []byte(tok))
	}
	walk(fn)
	return out
}

// docstring reports whether n is a string that stands as a statement: the
// documentation of a Python function.
func docstring(n *sitter.Node) bool {
	return n.Type() == "expression_statement" && n.ChildCount() == 1 && n.Child(0).Type() == "string"
}

// rustTest reports whether n is Rust test code, which sits in the file it
// tests: an item under #[test] or #[cfg(test)].
func rustTest(n *sitter.Node, src []byte) bool {
	if n.Type() != "function_item" && n.Type() != "mod_item" {
		return false
	}
	for p := n.PrevNamedSibling(); p != nil && (p.Type() == "attribute_item" || p.Type() == "line_comment"); p = p.PrevNamedSibling() {
		if a := p.Content(src); p.Type() == "attribute_item" && (strings.Contains(a, "cfg(test") || strings.HasSuffix(a, "test]")) {
			return true
		}
	}
	return false
}
