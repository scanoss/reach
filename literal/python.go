// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literal

import (
	"strconv"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/python"
)

// Python names the reader of Python expressions.
const Python = "python"

var pythonLanguage = &language{grammar: python.GetLanguage(), read: reader.python, unpack: "**"}

// python reads an expression: its value, or the expression as written when
// it is no literal.
func (r reader) python(n *sitter.Node) any {
	if v, ok := r.pyLiteral(n); ok {
		return v
	}
	return Expr(r.text(n))
}

// pyLiteral is the value of a node that reads as data, a name or a call.
func (r reader) pyLiteral(n *sitter.Node) (any, bool) {
	switch n.Type() {
	case "parenthesized_expression":
		if n.NamedChildCount() != 1 {
			return nil, false
		}
		return r.python(n.NamedChild(0)), true
	case "string", "concatenated_string":
		return asValue(r.pyText(n))
	case "integer", "float":
		return Number(r.text(n)), true
	case "unary_operator":
		return asValue(r.negative(n, r.python))
	case "true":
		return true, true
	case "false":
		return false, true
	case "none":
		return nil, true
	case "identifier":
		return Name(r.text(n)), true
	case "list", "tuple", "set":
		return r.pyList(n), true
	case "dictionary":
		return r.pyDict(n), true
	case "call":
		return r.pyCall(n)
	default:
		return nil, false
	}
}

func (r reader) pyList(n *sitter.Node) List {
	out := List{}
	for _, c := range namedChildren(n) {
		if c.Type() == "list_splat" {
			out = append(out, r.spread(c, r.python(c.NamedChild(0))))
			continue
		}
		out = append(out, r.entry(c, "", r.python(c)))
	}
	return out
}

func (r reader) pyDict(n *sitter.Node) Map {
	out := Map{}
	for _, c := range namedChildren(n) {
		switch c.Type() {
		case "dictionary_splat":
			out = append(out, r.spread(c, r.python(c.NamedChild(0))))
		case "pair":
			key := c.ChildByFieldName("key")
			e := r.entry(c, "", r.python(c.ChildByFieldName("value")))
			if k, ok := mapKey(r.python(key)); ok {
				e.Key = k
			} else {
				e.KeyExpr = r.text(key)
			}
			out = append(out, e)
		}
	}
	return out
}

// pyCall reads a call with its arguments; false when it unpacks any (`*a`,
// `**kw`). dict(a=1) is a dict literal written as a call.
func (r reader) pyCall(n *sitter.Node) (any, bool) {
	fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
	if fn == nil || args == nil || args.Type() != "argument_list" {
		return nil, false
	}
	call := Call{Text: r.text(n), Args: List{}, Kwargs: Map{}}
	for _, c := range namedChildren(args) {
		switch c.Type() {
		case "keyword_argument":
			call.Kwargs = append(call.Kwargs, r.entry(c, r.text(c.ChildByFieldName("name")), r.python(c.ChildByFieldName("value"))))
		case "list_splat", "dictionary_splat":
			return nil, false
		default:
			call.Args = append(call.Args, r.entry(c, "", r.python(c)))
		}
	}
	if r.text(fn) == "dict" && len(call.Args) == 0 {
		return call.Kwargs, true
	}
	return call, true
}

// pyText is the value of a string literal or of adjacent ones.
func (r reader) pyText(n *sitter.Node) (string, bool) {
	if n.Type() == "string" {
		return r.pyString(n)
	}
	var b strings.Builder
	for i := 0; i < int(n.NamedChildCount()); i++ {
		s, ok := r.pyString(n.NamedChild(i))
		if !ok {
			return "", false
		}
		b.WriteString(s)
	}
	return b.String(), true
}

// pyString is a string literal's value; false for an f-string with a
// replacement field or a bytes literal.
func (r reader) pyString(n *sitter.Node) (string, bool) {
	if n.Type() != "string" {
		return "", false
	}
	raw := false
	var b strings.Builder
	for i := 0; i < int(n.ChildCount()); i++ {
		c := n.Child(i)
		switch c.Type() {
		case "string_start":
			start := r.text(c)
			prefix := strings.ToLower(start[:strings.IndexAny(start, `"'`)])
			if strings.Contains(prefix, "b") {
				return "", false
			}
			raw = strings.Contains(prefix, "r")
		case "interpolation":
			return "", false
		case "string_content", "escape_sequence":
			part, ok := r.pyStringPart(c, raw)
			if !ok {
				return "", false
			}
			b.WriteString(part)
		}
	}
	return b.String(), true
}

// pyStringPart is a piece of a string literal's body, its escapes read
// unless the string is raw.
func (r reader) pyStringPart(c *sitter.Node, raw bool) (string, bool) {
	escaped := c.Type() == "escape_sequence" || (c.NamedChildCount() != 0 && !raw)
	if !escaped {
		return r.text(c), true
	}
	return pyUnescape(r.text(c))
}

func pyUnescape(s string) (string, bool) {
	out, err := strconv.Unquote(`"` + strings.ReplaceAll(s, `"`, `\"`) + `"`)
	return out, err == nil
}
