// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package literal models a source expression read as data: a string, number,
// boolean, null, list or map, nested. A part that is not a literal stays as
// written (Expr), a bare name as Name so a caller can resolve it, and a call
// as Call so a caller can read its arguments.
package literalcore

import "strconv"

// A value is a string, Number, bool, nil, List, Map, Name, Call or Expr.
type (
	// Entry is one element of a list or one key and value of a map, with the
	// line and column it is written at (Col is 0 when not known).
	Entry struct {
		Key   string
		Value any
		Line  int
		Col   int
		// Text is the value as written when it is a list; read from a syntax
		// tree (ReadNode), also when it is a map or a name.
		Text string
		// KeyExpr is a computed key as written; Key is then empty.
		KeyExpr string
		// Spread marks another container unpacked in place (`**base`,
		// `...base`, `*items`): Value is its source until Resolve reads it.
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
	// and, where the language has them, its keyword arguments.
	Call struct {
		Text   string
		Args   List
		Kwargs Map
	}
)

// IsLiteral reports whether v is data, whatever its parts are: not a name, a
// call or an expression.
func IsLiteral(v any) bool {
	switch v.(type) {
	case Name, Expr, Call:
		return false
	default:
		return true
	}
}

// Text is the source text of a value that is not a literal, "" for one that is.
func Text(v any) string {
	switch x := v.(type) {
	case Expr:
		return string(x)
	case Name:
		return string(x)
	case Call:
		return x.Text
	default:
		return ""
	}
}

// unknownText is the text of an entry whose key is not known (a spread that
// did not resolve, a computed key); ok is false for any other entry.
func (e Entry) unknownText() (text string, ok bool) {
	switch {
	case e.Spread:
		return Text(e.Value), true
	case e.KeyExpr != "":
		return e.KeyExpr, true
	default:
		return "", false
	}
}

// Presence is how Lookup found a key.
type Presence int

// A key is Missing, Found, or Maybe held by a part that is not known.
const (
	Missing Presence = iota
	Found
	Maybe
)

// Lookup is the value at key of v: a map's value, a list's element at that
// index, a call's positional argument at that index or its keyword argument
// of that name. A key that an unknown part may hold is Maybe, and its value
// that part's text as an Expr.
func Lookup(v any, key string) (any, Presence) {
	switch x := v.(type) {
	case Map: // {"k": v}: the value written under the key
		return x.lookup(key)
	case List: // [a, b]: the element at that index
		return x.lookup(key)
	case Call:
		if _, err := strconv.Atoi(key); err == nil {
			return x.Args.lookup(key) // f(a, b): a number steps into a positional argument
		}
		return x.Kwargs.lookup(key) // f(k=v): a name steps into a keyword argument
	default: // a scalar, a name or an expression has no parts
		return nil, Missing
	}
}

// lookup reads from the end: the last entry written with the key wins, and
// an unknown part written after it may have replaced it.
func (m Map) lookup(key string) (any, Presence) {
	var unknown any
	for i := len(m) - 1; i >= 0; i-- {
		if text, ok := m[i].unknownText(); ok {
			if unknown == nil {
				unknown = Expr(text)
			}
			continue
		}
		if m[i].Key != key {
			continue
		}
		if unknown != nil {
			return unknown, Maybe // written, then maybe written over
		}
		return m[i].Value, Found
	}
	if unknown != nil {
		return unknown, Maybe // not written, but an unknown part may hold it
	}
	return nil, Missing
}

// lookup stops at a spread: the indexes from there on are not known.
func (l List) lookup(key string) (any, Presence) {
	index, err := strconv.Atoi(key)
	if err != nil || index < 0 {
		return nil, Missing
	}
	for i, e := range l {
		if e.Spread {
			return Expr(Text(e.Value)), Maybe
		}
		if i == index {
			return e.Value, Found
		}
	}
	return nil, Missing
}

// exprKey is the key of the one-entry map Plain writes an expression as.
const exprKey = "$expr"

// Plain is v as plain data: a Map as map[string]any, a List as []any, a
// Number as int64 or float64, and a part that is not a literal as
// {"$expr": <text>}. A map's unknown part is its text under "$expr".
func Plain(v any) any {
	switch x := v.(type) {
	case Map:
		return x.plain()
	case List:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = Plain(e.Value)
		}
		return out
	case Number:
		return x.plain()
	case Name, Expr, Call:
		return map[string]any{exprKey: Text(x)}
	default:
		return v
	}
}

func (m Map) plain() map[string]any {
	out := make(map[string]any, len(m))
	for _, e := range m {
		if text, ok := e.unknownText(); ok {
			out[exprKey] = text
			continue
		}
		out[e.Key] = Plain(e.Value)
	}
	return out
}

func (n Number) plain() any {
	if i, err := strconv.ParseInt(string(n), 0, 64); err == nil {
		return i
	}
	if f, err := strconv.ParseFloat(string(n), 64); err == nil {
		return f
	}
	return string(n)
}
