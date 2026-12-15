// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literal

import (
	"reflect"
	"testing"
)

func TestParseJavaScript(t *testing.T) {
	for _, tc := range []struct {
		text string
		want any
	}{
		{`{ command: "npx", args: ['-y', ` + "`pkg`" + `], env: { ...process.env }, ARGS }`,
			map[string]any{"command": "npx", "args": []any{"-y", "pkg"}, "env": map[string]any{"...": Expr("process.env")}, "ARGS": Name("ARGS")}},
		{`["a", x.y] as const`, []any{"a", Expr("x.y")}},
		{`<Options>{ a: 1 }`, map[string]any{"a": Number("1")}},
		{"`a${b}`", Expr("`a${b}`")},
		{"``", ""},
		{`'it\'s "x"'`, `it's "x"`},
		{`-3`, Number("-3")},
		{`{ "quoted-key": 1, 2: null, u: undefined }`, map[string]any{"quoted-key": Number("1"), "2": nil, "u": nil}},
		{`new Worker("u", base)`, Call{Text: `new Worker("u", base)`, Args: List{{Value: "u", Line: 1}, {Value: Name("base"), Line: 1}}}},
		{`run(...parts)`, Expr(`run(...parts)`)},
	} {
		got, ok := ParseAt(JavaScript, tc.text, 1, 0)
		if got = shape(got); !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseAt(%q) = %#v, %v; want %#v", tc.text, got, ok, tc.want)
		}
	}
}

// A computed key and a method are keys that are not known.
func TestParseJavaScriptUnknownKeys(t *testing.T) {
	v, ok := ParseAt(JavaScript, `{ a: 1, [k]: 2, run() {} }`, 4, 0)
	want := Map{
		{Key: "a", Value: Number("1"), Line: 4},
		{KeyExpr: "[k]", Value: Number("2"), Line: 4},
		{KeyExpr: "run() {}", Value: Expr("run() {}"), Line: 4},
	}
	if !ok || !reflect.DeepEqual(v, want) {
		t.Errorf("ParseAt = %#v, %v; want %#v", v, ok, want)
	}
	if got, how := Lookup(v, "a"); got != Expr("run() {}") || how != Maybe {
		t.Errorf("Lookup a = %#v, %d", got, how)
	}
}
