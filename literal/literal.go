// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package literal reads a source expression as data: a string, number,
// boolean, null, list or map, nested, in the syntax of its language. A part
// that is not a literal stays as written (Expr), a bare name as Name, so a
// caller can resolve it, and a call as Call, so a caller can read its
// arguments.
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

// A value is a string, Number, bool, nil, List, Map, Name, Call or Expr.
type (
	// Entry is one element of a list or one key and value of a map, with the
	// line and column it is written at (Col is 0 when not known).
	Entry struct {
		Key   string
		Value any
		Line  int
		Col   int
		// KeyExpr is the key as written when it is not a literal (a computed
		// key); Key is then empty.
		KeyExpr string
		// Spread marks another container unpacked in place (`**base`,
		// `...base`, `*items`): Value is its source, a Map or List once
		// resolved (Resolve then puts its entries here instead).
		Spread bool
	}
	// List is a list literal's elements in source order (Key is empty).
	List []Entry
	// Map is a map literal's entries in source order.
	Map []Entry
	// Number is a numeric literal as written.
	Number string
	// Name is a bare identifier: a variable whose value the caller may know.
	Name string
	// Expr is an expression that is not a literal, as written.
	Expr string
	// Call is a call or construction: its text, its positional arguments
	// and, in Python, its keyword arguments. It is not a literal.
	Call struct {
		Text   string
		Args   List
		Kwargs Map
	}
)

// maxText bounds the text read: a larger value is not configuration.
const maxText = 64 << 10

var (
	parsers = map[string]*sync.Pool{
		Python:     {New: func() any { p := sitter.NewParser(); p.SetLanguage(python.GetLanguage()); return p }},
		JavaScript: {New: func() any { p := sitter.NewParser(); p.SetLanguage(typescript.GetLanguage()); return p }},
	}
)

// Parse reads text, one expression of lang, as a value, its entries numbered
// from line 1. ok is false when text does not parse as one expression.
func Parse(lang, text string) (v any, ok bool) { return ParseAt(lang, text, 1, 0) }

// ParseAt is Parse for a text that starts at the given line and column of
// its file (col 0: not known). In a language without a reader, only a quoted
// string, a number or a boolean reads as a value.
func ParseAt(lang, text string, line, col int) (v any, ok bool) {
	pool := parsers[lang]
	text = strings.TrimSpace(text)
	if text == "" || len(text) > maxText {
		return nil, false
	}
	if pool == nil {
		return scalar(text)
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
	r := reader{src: src, line: line, col: col}
	if lang == Python {
		return r.python(stmt.NamedChild(0)), true
	}
	return r.js(stmt.NamedChild(0)), true
}

// scalar reads a double-quoted string, a number or a boolean.
func scalar(text string) (any, bool) {
	switch {
	case text == "true" || text == "false":
		return text == "true", true
	case len(text) >= 2 && text[0] == '"':
		if s, err := strconv.Unquote(text); err == nil {
			return s, true
		}
	default:
		if _, err := strconv.ParseFloat(text, 64); err == nil {
			return Number(text), true
		}
	}
	return nil, false
}

type reader struct {
	src  []byte
	line int // the line the text starts on
	col  int // the column it starts at, 0 when not known
}

// entry is an entry of value v written at node n.
func (r reader) entry(n *sitter.Node, key string, v any) Entry {
	e := Entry{Key: key, Value: v, Line: r.line + int(n.StartPoint().Row)}
	switch p := n.StartPoint(); {
	case p.Row > 0:
		e.Col = int(p.Column) + 1
	case r.col > 0:
		e.Col = r.col + int(p.Column) - 1 // the text is parsed behind one "("
	}
	return e
}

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
		out := List{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			switch c := n.NamedChild(i); c.Type() {
			case "comment":
			case "list_splat":
				e := r.entry(c, "", r.python(c.NamedChild(0)))
				e.Spread = true
				out = append(out, e)
			default:
				out = append(out, r.entry(c, "", r.python(c)))
			}
		}
		return out
	case "dictionary":
		out := Map{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			switch c.Type() {
			case "dictionary_splat":
				e := r.entry(c, "", r.python(c.NamedChild(0)))
				e.Spread = true
				out = append(out, e)
			case "pair":
				e := r.entry(c, "", r.python(c.ChildByFieldName("value")))
				if k, ok := r.key(r.python(c.ChildByFieldName("key"))); ok {
					e.Key = k
				} else {
					e.KeyExpr = r.text(c.ChildByFieldName("key"))
				}
				out = append(out, e)
			}
		}
		return out
	case "call":
		call, ok := r.pyCall(n)
		if !ok {
			break
		}
		// dict(a=1, b=[...]) is a dict literal written as a call.
		if fn := n.ChildByFieldName("function"); r.text(fn) == "dict" && len(call.Args) == 0 {
			return call.Kwargs
		}
		return call
	}
	return Expr(r.text(n))
}

// pyCall reads a call's arguments; false when it unpacks any (`*a`, `**kw`).
func (r reader) pyCall(n *sitter.Node) (Call, bool) {
	args := n.ChildByFieldName("arguments")
	if args == nil || args.Type() != "argument_list" || n.ChildByFieldName("function") == nil {
		return Call{}, false
	}
	call := Call{Text: r.text(n), Args: List{}, Kwargs: Map{}}
	for i := 0; i < int(args.NamedChildCount()); i++ {
		c := args.NamedChild(i)
		switch c.Type() {
		case "keyword_argument":
			call.Kwargs = append(call.Kwargs, r.entry(c, r.text(c.ChildByFieldName("name")), r.python(c.ChildByFieldName("value"))))
		case "comment":
		case "list_splat", "dictionary_splat":
			return Call{}, false
		default:
			call.Args = append(call.Args, r.entry(c, "", r.python(c)))
		}
	}
	return call, true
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
		out := List{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			switch c := n.NamedChild(i); c.Type() {
			case "comment":
			case "spread_element":
				e := r.entry(c, "", r.js(c.NamedChild(0)))
				e.Spread = true
				out = append(out, e)
			default:
				out = append(out, r.entry(c, "", r.js(c)))
			}
		}
		return out
	case "object":
		out := Map{}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			switch c.Type() {
			case "pair":
				e := r.entry(c, "", r.js(c.ChildByFieldName("value")))
				if k, ok := r.jsKey(c.ChildByFieldName("key")); ok {
					e.Key = k
				} else {
					e.KeyExpr = r.text(c.ChildByFieldName("key"))
				}
				out = append(out, e)
			case "shorthand_property_identifier":
				out = append(out, r.entry(c, r.text(c), Name(r.text(c))))
			case "spread_element":
				e := r.entry(c, "", r.js(c.NamedChild(0)))
				e.Spread = true
				out = append(out, e)
			case "comment":
			default: // a method or accessor: a key whose value is no data
				out = append(out, Entry{KeyExpr: r.text(c), Value: Expr(r.text(c)), Line: r.line + int(c.StartPoint().Row)})
			}
		}
		return out
	case "call_expression", "new_expression":
		args := n.ChildByFieldName("arguments")
		if args == nil || args.Type() != "arguments" {
			break
		}
		call := Call{Text: r.text(n), Args: List{}}
		for i := 0; i < int(args.NamedChildCount()); i++ {
			c := args.NamedChild(i)
			switch c.Type() {
			case "comment":
			case "spread_element":
				return Expr(r.text(n))
			default:
				call.Args = append(call.Args, r.entry(c, "", r.js(c)))
			}
		}
		return call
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
	case List:
		return List(resolveEntries(x, resolve, depth, false))
	case Map:
		return Map(resolveEntries(x, resolve, depth, true))
	case Call:
		x.Args = List(resolveEntries(x.Args, resolve, depth, false))
		x.Kwargs = Map(resolveEntries(x.Kwargs, resolve, depth, true))
		return x
	}
	return v
}

// resolveEntries resolves the values of entries; a spread whose source
// resolves to a container of the same kind gives its entries in its place.
func resolveEntries(entries []Entry, resolve Resolver, depth int, isMap bool) []Entry {
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		e.Value = resolveDepth(e.Value, resolve, depth)
		if e.Spread {
			var inner []Entry
			switch src := e.Value.(type) {
			case Map:
				if isMap {
					inner = src
				}
			case List:
				if !isMap {
					inner = src
				}
			}
			if inner != nil {
				out = append(out, inner...)
				continue
			}
			e.Value = Expr(exprText(e.Value))
		}
		out = append(out, e)
	}
	return out
}

// exprText is the source text of a value that is not a literal.
func exprText(v any) string {
	switch x := v.(type) {
	case Expr:
		return string(x)
	case Name:
		return string(x)
	case Call:
		return x.Text
	}
	return ""
}

// Open reports whether a list or map has a part that is not known: a
// spread that did not resolve, or a computed key.
func Open(v any) bool {
	var entries []Entry
	switch x := v.(type) {
	case Map:
		entries = x
	case List:
		entries = x
	}
	for _, e := range entries {
		if e.Spread || e.KeyExpr != "" {
			return true
		}
	}
	return false
}

// How Lookup found a key.
const (
	Missing = iota // m has no such key
	Found          // m holds the key
	Maybe          // a part of m that is not known may hold it
)

// Lookup is the value at key of m: a map's value (the last entry written
// with the key), a list's element at that index, a call's positional
// argument at that index or its keyword argument of that name. A key that a
// part of m that is not known may hold (a spread, a computed key written
// after it, or anywhere when the key is not written) is Maybe, and its value
// that part's text, as an Expr.
func Lookup(m any, key string) (any, int) {
	switch x := m.(type) {
	case Map:
		var open any
		for i := len(x) - 1; i >= 0; i-- {
			switch e := x[i]; {
			case e.Spread:
				if open == nil {
					open = Expr(exprText(e.Value))
				}
			case e.KeyExpr != "":
				if open == nil {
					open = Expr(e.KeyExpr)
				}
			case e.Key == key:
				if open != nil {
					return open, Maybe // written, then maybe written over
				}
				return e.Value, Found
			}
		}
		if open != nil {
			return open, Maybe
		}
	case List:
		i, err := strconv.Atoi(key)
		if err != nil || i < 0 {
			return nil, Missing
		}
		for j, e := range x {
			if e.Spread {
				return Expr(exprText(e.Value)), Maybe // the indexes from here on are not known
			}
			if j == i {
				return e.Value, Found
			}
		}
	case Call:
		if _, err := strconv.Atoi(key); err == nil {
			return Lookup(x.Args, key)
		}
		return Lookup(x.Kwargs, key)
	}
	return nil, Missing
}

// Get is Lookup's value, ok when the key is Found or Maybe.
func Get(m any, key string) (any, bool) {
	v, how := Lookup(m, key)
	return v, how != Missing
}

// ExprKey is the key of the one-entry map Plain writes an expression as.
const ExprKey = "$expr"

// Plain is v as plain data: a Map as map[string]any, a List as []any, a
// Number as int64 or float64, and a part that is not a literal as
// {"$expr": <text>}. A map with a part that is not known (Open) holds that
// part's text under "$expr".
func Plain(v any) any {
	switch x := v.(type) {
	case Map:
		out := make(map[string]any, len(x))
		for _, e := range x {
			switch {
			case e.Spread:
				out[ExprKey] = exprText(e.Value)
			case e.KeyExpr != "":
				out[ExprKey] = e.KeyExpr
			default:
				out[e.Key] = Plain(e.Value)
			}
		}
		return out
	case List:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = Plain(e.Value)
		}
		return out
	case Call:
		return map[string]any{ExprKey: x.Text}
	case Number:
		if n, err := strconv.ParseInt(string(x), 0, 64); err == nil {
			return n
		}
		if f, err := strconv.ParseFloat(string(x), 64); err == nil {
			return f
		}
		return string(x)
	case Name:
		return map[string]any{ExprKey: string(x)}
	case Expr:
		return map[string]any{ExprKey: string(x)}
	}
	return v
}

// IsLiteral reports whether v is a literal: not a name, a call or an
// expression, whatever its parts are.
func IsLiteral(v any) bool {
	switch v.(type) {
	case Name, Expr, Call:
		return false
	}
	return true
}

// Text is the source text of a value that is not a literal, "" for one that is.
func Text(v any) string { return exprText(v) }
