// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package literal reads a literal written in source code as a value: a
// string, Number, bool, nil, List, Map, Name, Call or Expr.
package literal

import "github.com/scanoss/reach/internal/literalcore"

// The values a literal reads as.
type (
	Entry    = literalcore.Entry
	List     = literalcore.List
	Map      = literalcore.Map
	Number   = literalcore.Number
	Name     = literalcore.Name
	Expr     = literalcore.Expr
	Call     = literalcore.Call
	Presence = literalcore.Presence
	Resolver = literalcore.Resolver
)

// The languages with a reader of their own.
const (
	Python     = literalcore.Python
	JavaScript = literalcore.JavaScript
)

// How Lookup found a key.
const (
	Missing = literalcore.Missing
	Found   = literalcore.Found
	Maybe   = literalcore.Maybe
)

// IsLiteral reports whether v is data: not a name, a call or an expression.
func IsLiteral(v any) bool { return literalcore.IsLiteral(v) }

// Text is the source text of a value that is not a literal, "" for one that is.
func Text(v any) string { return literalcore.Text(v) }

// Lookup is the value at key of v.
func Lookup(v any, key string) (any, Presence) { return literalcore.Lookup(v, key) }

// Plain is v as plain data.
func Plain(v any) any { return literalcore.Plain(v) }

// Unpacked is the expression an argument of a call unpacks as keyword arguments.
func Unpacked(lang, argument string) (source string, ok bool) {
	return literalcore.Unpacked(lang, argument)
}

// ParseAt reads text, one expression of lang that starts at the given line
// and column of its file (col 0: not known), as a value.
func ParseAt(lang, text string, line, col int) (v any, ok bool) {
	return literalcore.ParseAt(lang, text, line, col)
}

// Resolve replaces each Name in v that resolve knows with its value.
func Resolve(v any, resolve Resolver) any { return literalcore.Resolve(v, resolve) }
