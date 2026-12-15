// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package literal reads a source expression as data: a string, number,
// boolean, null, list or map, nested, in the syntax of its language. A part
// that is not a literal stays as written (Expr), a bare name as Name, so a
// caller can resolve it.
package literal

import (
	"context"
	"strconv"
	"strings"
	"sync"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// Languages a value is read in.
const (
	Python     = "python"
	JavaScript = "javascript"
)

// A value is a string, Number, bool, nil, []any, map[string]any, Name or Expr.
type (
	// Number is a numeric literal as written.
	Number string
	// Name is a bare identifier: a variable whose value the caller may know.
	Name string
	// Expr is an expression that is not a literal, as written.
	Expr string
)

// maxText bounds the text read: a larger value is not configuration.
const maxText = 64 << 10

var (
	parsers = map[string]*sync.Pool{
		Python:     {New: func() any { p := sitter.NewParser(); p.SetLanguage(python.GetLanguage()); return p }},
		JavaScript: {New: func() any { p := sitter.NewParser(); p.SetLanguage(typescript.GetLanguage()); return p }},
	}
)

// Parse reads text, one expression of lang, as a value. ok is false when
// lang is not supported or text does not parse as one expression.
func Parse(lang, text string) (v any, ok bool) {
	pool := parsers[lang]
	text = strings.TrimSpace(text)
	if pool == nil || text == "" || len(text) > maxText {
		return nil, false
	}
	p := pool.Get().(*sitter.Parser)
	defer pool.Put(p)
	// Parenthesised, an object literal is not a block and a multi-line value one expression.
	src := []byte("(" + text + "\n)")
	tree, err := p.ParseCtx(context.Background(), nil, src)
	if err != nil || tree == nil {
		return nil, false
	}
	defer tree.Close()
	root := tree.RootNode()
	if root.HasError() || root.NamedChildCount() != 1 {
		return nil, false
	}
	stmt := root.NamedChild(0)
	if stmt.NamedChildCount() != 1 {
		return nil, false
	}
	r := reader{src: src}
	if lang == Python {
		return r.python(stmt.NamedChild(0)), true
	}
	return r.js(stmt.NamedChild(0)), true
}

type reader struct{ src []byte }

func (r reader) text(n *sitter.Node) string { return n.Content(r.src) }

func (r reader) python(n *sitter.Node) any { //nolint:gocyclo // one case per literal kind
	switch n.Type() {
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return r.python(n.NamedChild(0))
		}
	case "string":
		if s, ok := r.pyString(n); ok {
			return s
		}
	case "concatenated_string":
		var b strings.Builder
		for i := 0; i < int(n.NamedChildCount()); i++ {
			s, ok := r.pyString(n.NamedChild(i))
			if !ok {
				return Expr(r.text(n))
			}
			b.WriteString(s)
		}
		return b.String()
	case "integer", "float":
		return Number(r.text(n))
	case "unary_operator":
		if op := n.ChildByFieldName("operator"); op != nil && r.text(op) == "-" {
			if num, ok := r.python(n.ChildByFieldName("argument")).(Number); ok {
				return Number("-" + string(num))
			}
		}
	case "true":
		return true
	case "false":
		return false
	case "none":
		return nil
	case "identifier":
		return Name(r.text(n))
	case "list", "tuple", "set":
		out := []any{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if c := n.NamedChild(i); c.Type() != "comment" {
				out = append(out, r.python(c))
			}
		}
		return out
	case "dictionary":
		out := map[string]any{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			if c.Type() != "pair" {
				continue // a comment or **splat
			}
			if k, ok := r.key(r.python(c.ChildByFieldName("key"))); ok {
				out[k] = r.python(c.ChildByFieldName("value"))
			}
		}
		return out
	case "call":
		// dict(a=1, b=[...]) is a dict literal written as a call.
		if fn := n.ChildByFieldName("function"); fn != nil && r.text(fn) == "dict" {
			if m, ok := r.pyDictCall(n.ChildByFieldName("arguments")); ok {
				return m
			}
		}
	}
	return Expr(r.text(n))
}

func (r reader) pyDictCall(args *sitter.Node) (map[string]any, bool) {
	if args == nil {
		return nil, false
	}
	out := map[string]any{}
	for i := 0; i < int(args.NamedChildCount()); i++ {
		c := args.NamedChild(i)
		switch c.Type() {
		case "keyword_argument":
			out[r.text(c.ChildByFieldName("name"))] = r.python(c.ChildByFieldName("value"))
		case "comment":
		default:
			return nil, false
		}
	}
	return out, true
}

// pyString is a Python string literal's value; false for an f-string with
// a replacement field or a bytes literal.
func (r reader) pyString(n *sitter.Node) (string, bool) {
	if n.Type() != "string" {
		return "", false
	}
	var prefix string
	var b strings.Builder
	for i := 0; i < int(n.ChildCount()); i++ {
		c := n.Child(i)
		switch c.Type() {
		case "string_start":
			start := r.text(c)
			cut := strings.IndexAny(start, `"'`)
			prefix = strings.ToLower(start[:cut])
			if strings.Contains(prefix, "b") {
				return "", false
			}
		case "string_content":
			if c.NamedChildCount() != 0 && !strings.Contains(prefix, "r") {
				// escape sequences
				s, ok := pyUnescape(r.text(c))
				if !ok {
					return "", false
				}
				b.WriteString(s)
				continue
			}
			b.WriteString(r.text(c))
		case "interpolation":
			return "", false
		case "escape_sequence":
			s, ok := pyUnescape(r.text(c))
			if !ok {
				return "", false
			}
			b.WriteString(s)
		}
	}
	return b.String(), true
}

func pyUnescape(s string) (string, bool) {
	out, err := strconv.Unquote(`"` + strings.ReplaceAll(s, `"`, `\"`) + `"`)
	if err != nil {
		return "", false
	}
	return out, true
}

func (r reader) js(n *sitter.Node) any { //nolint:gocyclo // one case per literal kind
	switch n.Type() {
	case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion":
		// A cast reads as its operand.
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if c := n.NamedChild(i); !strings.HasSuffix(c.Type(), "type") && c.Type() != "type_arguments" {
				return r.js(c)
			}
		}
	case "string":
		if s, ok := jsString(r.text(n)); ok {
			return s
		}
	case "template_string":
		if n.NamedChildCount() == 0 || !hasSubstitution(n) {
			t := r.text(n)
			return t[1 : len(t)-1]
		}
	case "number":
		return Number(r.text(n))
	case "unary_expression":
		if op := n.ChildByFieldName("operator"); op != nil && r.text(op) == "-" {
			if num, ok := r.js(n.ChildByFieldName("argument")).(Number); ok {
				return Number("-" + string(num))
			}
		}
	case "true":
		return true
	case "false":
		return false
	case "null", "undefined":
		return nil
	case "identifier":
		if r.text(n) == "undefined" {
			return nil
		}
		return Name(r.text(n))
	case "array":
		out := []any{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if c := n.NamedChild(i); c.Type() != "comment" {
				out = append(out, r.js(c))
			}
		}
		return out
	case "object":
		out := map[string]any{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			switch c.Type() {
			case "pair":
				if k, ok := r.jsKey(c.ChildByFieldName("key")); ok {
					out[k] = r.js(c.ChildByFieldName("value"))
				}
			case "shorthand_property_identifier":
				out[r.text(c)] = Name(r.text(c))
			}
		}
		return out
	}
	return Expr(r.text(n))
}

func hasSubstitution(n *sitter.Node) bool {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if n.NamedChild(i).Type() == "template_substitution" {
			return true
		}
	}
	return false
}

func (r reader) jsKey(n *sitter.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type() {
	case "property_identifier":
		return r.text(n), true
	case "string":
		return jsString(r.text(n))
	case "number":
		return r.text(n), true
	}
	return "", false
}

// key is a map key read as a string: a string or a number.
func (r reader) key(v any) (string, bool) {
	switch k := v.(type) {
	case string:
		return k, true
	case Number:
		return string(k), true
	}
	return "", false
}

func jsString(t string) (string, bool) {
	if len(t) < 2 {
		return "", false
	}
	body := t[1 : len(t)-1]
	if t[0] == '\'' {
		body = strings.ReplaceAll(strings.ReplaceAll(body, `\'`, `'`), `"`, `\"`)
	}
	s, err := strconv.Unquote(`"` + body + `"`)
	if err != nil {
		return "", false
	}
	return s, true
}

// Resolver returns the value a name holds, if known.
type Resolver func(name string) (any, bool)

// maxDepth bounds how many names deep Resolve follows a value.
const maxDepth = 4

// Resolve replaces each Name in v that resolve knows with its value, nested
// names included, up to maxDepth names deep; an unknown name becomes an Expr.
func Resolve(v any, resolve Resolver) any {
	return resolveDepth(v, resolve, 0)
}

func resolveDepth(v any, resolve Resolver, depth int) any {
	switch x := v.(type) {
	case Name:
		if depth < maxDepth && resolve != nil {
			if got, ok := resolve(string(x)); ok {
				return resolveDepth(got, resolve, depth+1)
			}
		}
		return Expr(x)
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = resolveDepth(e, resolve, depth)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, e := range x {
			out[k] = resolveDepth(e, resolve, depth)
		}
		return out
	}
	return v
}

// IsContainer reports whether v is a list or a map.
func IsContainer(v any) bool {
	switch v.(type) {
	case []any, map[string]any:
		return true
	}
	return false
}
