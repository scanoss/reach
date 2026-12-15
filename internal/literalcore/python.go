// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

import (
	"strconv"
	"strings"
	"unicode"
	"unicode/utf16"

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
	var form pyStringForm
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
			form = pyStringForm{raw: strings.Contains(prefix, "r"), format: strings.Contains(prefix, "f")}
		case "interpolation":
			return "", false
		case "string_end":
			// A raw string whose whole body is an escaped quote (r'\'') ends in
			// string_end with no content: refuse rather than read "".
			if strings.Contains(r.text(c), `\`) {
				return "", false
			}
		case "string_content":
			part, ok := pyDecode(r.text(c), form)
			if !ok {
				return "", false
			}
			b.WriteString(part)
		}
	}
	return b.String(), true
}

// pyStringForm is what a string's prefix changes in how its body reads.
type pyStringForm struct {
	raw    bool // r: a backslash is itself
	format bool // f: {{ and }} are one brace
}

// pyDecode is the value of a str literal's body. A named escape (\N{...}) and
// a lone surrogate do not read: Go has no table for the one and cannot hold
// the other.
func pyDecode(body string, form pyStringForm) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(body); i++ {
		c := body[i]
		switch {
		case form.format && (c == '{' || c == '}') && i+1 < len(body) && body[i+1] == c:
			b.WriteByte(c)
			i++
		case c == '\r':
			// Source newlines read as \n, as Python reads its files.
			b.WriteByte('\n')
			if i+1 < len(body) && body[i+1] == '\n' {
				i++
			}
		case c != '\\' || form.raw || i+1 == len(body):
			b.WriteByte(c)
		case form.format && (body[i+1] == '{' || body[i+1] == '}'):
			// A backslash before a brace stays; the brace pairs on its own.
			b.WriteByte(c)
		default:
			n, ok := pyEscape(&b, body[i+1:])
			if !ok {
				return "", false
			}
			i += n
		}
	}
	return b.String(), true
}

var pySimpleEscapes = map[byte]byte{
	'\\': '\\', '\'': '\'', '"': '"', 'a': '\a', 'b': '\b', 'f': '\f', 'n': '\n', 'r': '\r', 't': '\t', 'v': '\v',
}

// pyEscape writes the escape rest starts with, rest being what follows the
// backslash, and returns how many bytes of rest it read.
func pyEscape(b *strings.Builder, rest string) (int, bool) {
	c := rest[0]
	if v, ok := pySimpleEscapes[c]; ok {
		b.WriteByte(v)
		return 1, true
	}
	switch {
	case c == '\n':
		return 1, true
	case c == '\r':
		if strings.HasPrefix(rest, "\r\n") {
			return 2, true
		}
		return 1, true
	case c >= '0' && c <= '7':
		n := 1
		for n < 3 && n < len(rest) && rest[n] >= '0' && rest[n] <= '7' {
			n++
		}
		v, _ := strconv.ParseUint(rest[:n], 8, 16) // three octal digits: at most 0o777
		b.WriteRune(rune(v))
		return n, true
	case c == 'x':
		return pyHexEscape(b, rest, 2)
	case c == 'u':
		return pyHexEscape(b, rest, 4)
	case c == 'U':
		return pyHexEscape(b, rest, 8)
	case c == 'N':
		return 0, false
	}
	// An escape Python does not know keeps its backslash.
	b.WriteByte('\\')
	b.WriteByte(c)
	return 1, true
}

// pyHexEscape reads x, u or U followed by exactly digits hex digits.
func pyHexEscape(b *strings.Builder, rest string, digits int) (int, bool) {
	if len(rest) < 1+digits {
		return 0, false
	}
	v, err := strconv.ParseUint(rest[1:1+digits], 16, 32)
	if err != nil || v > unicode.MaxRune || utf16.IsSurrogate(rune(v)) {
		return 0, false
	}
	b.WriteRune(rune(v))
	return 1 + digits, true
}
