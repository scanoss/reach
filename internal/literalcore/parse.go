// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

import (
	"context"
	"strconv"
	"strings"
	"sync"

	sitter "github.com/smacker/go-tree-sitter"
)

// languages are the readers, by name. Each language declares its own in
// its own file.
var languages = map[string]*language{
	Python:     pythonLanguage,
	JavaScript: javascriptLanguage,
}

// maxText bounds the text read: a larger value is data, not configuration.
const maxText = 64 << 10

// language is a grammar and the reader of its expressions.
type language struct {
	grammar *sitter.Language
	read    func(reader, *sitter.Node) any
	// unpack prefixes an argument that passes a map as keyword arguments;
	// "" in a language with no such argument.
	unpack  string
	parsers sync.Pool
}

// parser is a parser of the language, to give back with parsers.Put.
func (l *language) parser() *sitter.Parser {
	if p, ok := l.parsers.Get().(*sitter.Parser); ok {
		return p
	}
	p := sitter.NewParser()
	p.SetLanguage(l.grammar)
	return p
}

// Unpacked is the expression an argument of a call unpacks as keyword
// arguments (`**options`), when argument is written that way in lang.
func Unpacked(lang, argument string) (source string, ok bool) {
	l := languages[lang]
	if l == nil || l.unpack == "" {
		return "", false
	}
	return strings.CutPrefix(strings.TrimSpace(argument), l.unpack)
}

// ParseAt reads text, one expression of lang that starts at the given line
// and column of its file (col 0: not known), as a value. ok is false when
// text is not one expression. In a language without a reader, only a quoted
// string, a number or a boolean reads as a value.
func ParseAt(lang, text string, line, col int) (v any, ok bool) {
	text = strings.TrimSpace(text)
	if text == "" || len(text) > maxText {
		return nil, false
	}
	l := languages[lang]
	if l == nil {
		return scalar(text)
	}
	return l.parse(text, reader{line: line, col: col})
}

func (l *language) parse(text string, r reader) (any, bool) {
	p := l.parser()
	defer l.parsers.Put(p)
	// Parenthesised, a map literal is not a block and a multi-line value is one expression.
	r.src = []byte("(" + text + "\n)")
	tree, err := p.ParseCtx(context.Background(), nil, r.src)
	if err != nil || tree == nil {
		return nil, false
	}
	defer tree.Close()
	root := tree.RootNode()
	if root.HasError() || root.NamedChildCount() != 1 || root.NamedChild(0).NamedChildCount() != 1 {
		return nil, false
	}
	return l.read(r, root.NamedChild(0).NamedChild(0)), true
}

// scalar reads a double-quoted string, a number or a boolean.
func scalar(text string) (any, bool) {
	if text == "true" || text == "false" {
		return text == "true", true
	}
	if text[0] == '"' {
		s, err := strconv.Unquote(text)
		return s, err == nil
	}
	if _, err := strconv.ParseFloat(text, 64); err != nil {
		return nil, false
	}
	return Number(text), true
}

// reader reads the nodes of one parsed text.
type reader struct {
	src  []byte
	line int // the line the text starts on
	col  int // the column it starts at, 0 when not known
	// texts keeps the text of each map and name entry too (Entry.Text).
	texts bool
}

func (r reader) text(n *sitter.Node) string { return n.Content(r.src) }

// entry is an entry of value v written at node n.
func (r reader) entry(n *sitter.Node, key string, v any) Entry {
	at := n.StartPoint()
	e := Entry{Key: key, Value: v, Line: r.line + int(at.Row)}
	switch {
	case at.Row > 0:
		e.Col = int(at.Column) + 1
	case r.col > 0:
		e.Col = r.col + int(at.Column) - 1 // the text is parsed behind one "("
	}
	if r.written(v) {
		if value := n.ChildByFieldName("value"); value != nil {
			n = value
		}
		e.Text = r.text(n)
	}
	return e
}

// written reports whether an entry of value v keeps its text: a list, and
// with texts a map and a name too.
func (r reader) written(v any) bool {
	switch v.(type) {
	case List:
		return true
	case Map, Name:
		return r.texts
	}
	return false
}

// spread is the entry of a container unpacked in place at node n.
func (r reader) spread(n *sitter.Node, source any) Entry {
	e := r.entry(n, "", source)
	e.Spread = true
	return e
}

// negative is the number a unary minus node negates.
func (r reader) negative(n *sitter.Node, read func(*sitter.Node) any) (Number, bool) {
	op, arg := n.ChildByFieldName("operator"), n.ChildByFieldName("argument")
	if op == nil || arg == nil || r.text(op) != "-" {
		return "", false
	}
	num, ok := read(arg).(Number)
	return "-" + num, ok
}

// asValue widens a typed reader's result to a value.
func asValue[T any](v T, ok bool) (any, bool) {
	if !ok {
		return nil, false
	}
	return v, true
}

// mapKey is a literal key read as a string: a string or a number.
func mapKey(v any) (string, bool) {
	switch k := v.(type) {
	case string:
		return k, true
	case Number:
		return string(k), true
	default:
		return "", false
	}
}

// namedChildren are the named children of n that are no comment.
func namedChildren(n *sitter.Node) []*sitter.Node {
	out := make([]*sitter.Node, 0, n.NamedChildCount())
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if c := n.NamedChild(i); c.Type() != "comment" {
			out = append(out, c)
		}
	}
	return out
}
