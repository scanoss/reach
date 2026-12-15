// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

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

// Strings decode as JavaScript does: an escape the language keeps as its
// letter stays that letter, and a legacy octal escape is not a literal.
func TestParseJavaScriptStrings(t *testing.T) {
	for _, tc := range []struct {
		text string
		want any
	}{
		{`'\a\d'`, "ad"},
		{`'\/path'`, "/path"},
		{`'\u{41}\u0042'`, "AB"},
		{`'\uD83D\uDE00'`, "\U0001F600"},
		{`'\0'`, "\x00"},
		{"`tab\\t`", "tab\t"},
		{"`cost \\${x}`", "cost ${x}"},
		{`'\101'`, Expr(`'\101'`)},
		{`'\uDE00'`, Expr(`'\uDE00'`)},
		{"`a${`b${c}`}`", Expr("`a${`b${c}`}`")},
		{"tag`x`", Expr("tag`x`")},
		{`{ "a\/b": 1 }`, map[string]any{"a/b": Number("1")}},
	} {
		got, ok := ParseAt(JavaScript, tc.text, 1, 0)
		if got = shape(got); !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseAt(%q) = %#v, %v; want %#v", tc.text, got, ok, tc.want)
		}
	}
}

// A quoted key that does not decode is a key that is not known.
func TestParseJavaScriptUndecodedKey(t *testing.T) {
	v, ok := ParseAt(JavaScript, `{ "\101": 1 }`, 1, 0)
	want := Map{{KeyExpr: `"\101"`, Value: Number("1"), Line: 1}}
	if !ok || !reflect.DeepEqual(v, want) {
		t.Errorf("ParseAt = %#v, %v; want %#v", v, ok, want)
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
