// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"
	"testing"

	"github.com/scanoss/reach/literal"
)

// cells are variables with fixed values.
type cells map[string]cell

func (c cells) lookup(name string) (cell, bool) {
	v, ok := c[name]
	return v, ok
}

// pathForm is a path with a condition, as a card writes it.
func pathForm(path string, pairs ...any) *OMap {
	m := &OMap{}
	m.Set("var", path)
	for i := 0; i < len(pairs); i += 2 {
		m.Set(pairs[i], pairs[i+1])
	}
	return m
}

func TestParsePathsErrors(t *testing.T) {
	for _, tc := range []struct {
		in   any
		want string
	}{
		{[]any{}, "no path"},
		{"1X", "is not a path"},
		{"X..a", "is not a path"},
		{true, "is not a path"},
		{pathForm("X", "other", 1), "unknown keys"},
		{pathForm("X", "string", "yes"), "want true"},
		{pathForm("X", "regex", "("), "does not compile"},
		{pathForm("X", "regex", ""), "does not compile"},
		{[]any{"X", "bad path"}, "is not a path"},
	} {
		if _, err := parsePaths(tc.in); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("parsePaths(%v) error = %v, want %q", tc.in, err, tc.want)
		}
	}
}

func TestFirstPath(t *testing.T) {
	worker := literal.Map{
		{Key: "command", Value: "npx"},
		{Key: "args", Value: literal.List{{Value: "-y"}, {Value: literal.Name("pkg")}}},
		{Key: "client", Value: literal.Call{Text: `Client("u", retries=2)`, Args: literal.List{{Value: "u"}}, Kwargs: literal.Map{{Key: "retries", Value: literal.Number("2")}}}},
	}
	open := literal.Map{{Key: "command", Value: "npx"}, {Spread: true, Value: literal.Expr("rest")}}
	vars := cells{"W": cellOf(worker), "OPEN": cellOf(open), "E": cellOf(literal.Expr("load()")), "S": cellOf("https://h/x")}
	for _, tc := range []struct {
		name string
		in   any
		want any // the cell's value, or its source text as an Expr; nil: no value
	}{
		{"a variable", "S", "https://h/x"},
		{"a key", "W.command", "npx"},
		{"a list index", "W.args.0", "-y"},
		{"an element that is no literal", "W.args.1", literal.Expr("pkg")},
		{"a call's positional argument", "W.client.0", "u"},
		{"a call's keyword argument", "W.client.retries", literal.Number("2")},
		{"a missing key", "W.url", nil},
		{"a step into a scalar", "S.host", nil},
		{"an unknown variable", "NOPE", nil},
		{"the first alternative that exists", []any{"W.url", "W.command"}, "npx"},
		{"an expression that exists wins over a later literal", []any{"E", "S"}, literal.Expr("load()")},
		{"a key an open map may hold loses to one that exists", []any{"OPEN.url", "W.command"}, "npx"},
		{"a key an open map may hold", []any{"W.url", "OPEN.url"}, literal.Expr("rest")},
		{"a string", pathForm("S", "string", true), "https://h/x"},
		{"not a string", pathForm("W.args", "string", true), nil},
		{"an expression is no string", pathForm("E", "string", true), nil},
		{"a string the regex matches from its start", pathForm("S", "regex", "https?://"), "https://h/x"},
		{"a string the regex matches later", pathForm("S", "regex", "h/x"), nil},
	} {
		paths, err := parsePaths(tc.in)
		if err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		got, ok := firstPath(paths, vars)
		var value any
		switch {
		case !ok:
		case got.literal:
			value = got.value
		default:
			value = literal.Expr(got.source)
		}
		if value != tc.want {
			t.Errorf("%s: firstPath = %#v, want %#v", tc.name, value, tc.want)
		}
	}
}
