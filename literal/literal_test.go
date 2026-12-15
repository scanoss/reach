// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literal

import (
	"reflect"
	"testing"
)

func TestParsePython(t *testing.T) {
	for _, tc := range []struct {
		text string
		want any
	}{
		{`["-y", 'pkg@1.0']`, []any{"-y", "pkg@1.0"}},
		{`("a",)`, []any{"a"}},
		{`"a" "b"`, "ab"},
		{`"tab\tx"`, "tab\tx"},
		{`r"\d"`, `\d`},
		{`f"x{y}"`, Expr(`f"x{y}"`)},
		{`{"math": {"command": "python", "args": [ARG, 1, -2.5, True, None]}, **rest}`,
			map[string]any{"math": map[string]any{"command": "python", "args": []any{Name("ARG"), Number("1"), Number("-2.5"), true, nil}}}},
		{"{\n  'url': os.environ['U'],  # comment\n}", map[string]any{"url": Expr("os.environ['U']")}},
		{`dict(command="uvx", args=["x"])`, map[string]any{"command": "uvx", "args": []any{"x"}}},
		{`ARGS`, Name("ARGS")},
	} {
		got, ok := Parse(Python, tc.text)
		if !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%q) = %#v, %v; want %#v", tc.text, got, ok, tc.want)
		}
	}
}

func TestParseJavaScript(t *testing.T) {
	for _, tc := range []struct {
		text string
		want any
	}{
		{`{ command: "npx", args: ['-y', ` + "`pkg`" + `], env: { ...process.env }, ARGS }`,
			map[string]any{"command": "npx", "args": []any{"-y", "pkg"}, "env": map[string]any{}, "ARGS": Name("ARGS")}},
		{`["a", x.y] as const`, []any{"a", Expr("x.y")}},
		{"`a${b}`", Expr("`a${b}`")},
		{`{ "quoted-key": 1, 2: null, u: undefined }`, map[string]any{"quoted-key": Number("1"), "2": nil, "u": nil}},
		{`new URL("http://x")`, Expr(`new URL("http://x")`)},
	} {
		got, ok := Parse(JavaScript, tc.text)
		if !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%q) = %#v, %v; want %#v", tc.text, got, ok, tc.want)
		}
	}
}

func TestResolve(t *testing.T) {
	names := map[string]any{"A": []any{"-y", Name("B")}, "B": "pkg", "LOOP": Name("LOOP")}
	got := Resolve(map[string]any{"args": Name("A"), "x": Name("LOOP"), "y": Name("NOPE")}, func(n string) (any, bool) {
		v, ok := names[n]
		return v, ok
	})
	want := map[string]any{"args": []any{"-y", "pkg"}, "x": Expr("LOOP"), "y": Expr("NOPE")}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("Resolve = %#v, want %#v", got, want)
	}
}

func TestParseRejects(t *testing.T) {
	for _, text := range []string{"", "a = 1", "f("} {
		if _, ok := Parse(Python, text); ok {
			t.Errorf("Parse(%q) ok", text)
		}
	}
	if _, ok := Parse("rust", "1"); ok {
		t.Error("unsupported language parsed")
	}
}
