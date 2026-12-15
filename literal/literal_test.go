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
			map[string]any{"math": map[string]any{"command": "python", "args": []any{Name("ARG"), Number("1"), Number("-2.5"), true, nil}}, "...": Name("rest")}},
		{`Spec("a", mode=[1])`, Call{Text: `Spec("a", mode=[1])`, Args: List{{Value: "a", Line: 1}}, Kwargs: Map{{Key: "mode", Value: List{{Value: Number("1"), Line: 1}}, Line: 1}}}},
		{"{\n  'url': os.environ['U'],  # comment\n}", map[string]any{"url": Expr("os.environ['U']")}},
		{`dict(command="uvx", args=["x"])`, map[string]any{"command": "uvx", "args": []any{"x"}}},
		{`ARGS`, Name("ARGS")},
	} {
		got, ok := Parse(Python, tc.text)
		if got = plain(got); !ok || !reflect.DeepEqual(got, tc.want) {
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
			map[string]any{"command": "npx", "args": []any{"-y", "pkg"}, "env": map[string]any{"...": Expr("process.env")}, "ARGS": Name("ARGS")}},
		{`["a", x.y] as const`, []any{"a", Expr("x.y")}},
		{"`a${b}`", Expr("`a${b}`")},
		{`{ "quoted-key": 1, 2: null, u: undefined }`, map[string]any{"quoted-key": Number("1"), "2": nil, "u": nil}},
	} {
		got, ok := Parse(JavaScript, tc.text)
		if got = plain(got); !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("Parse(%q) = %#v, %v; want %#v", tc.text, got, ok, tc.want)
		}
	}
}

// plain is v with its maps and lists as Go maps and slices, its other parts kept.
func plain(v any) any {
	switch x := v.(type) {
	case Map:
		out := map[string]any{}
		for _, e := range x {
			if e.Spread {
				e.Key = "..."
			}
			out[e.Key] = plain(e.Value)
		}
		return out
	case List:
		out := []any{}
		for _, e := range x {
			out = append(out, plain(e.Value))
		}
		return out
	}
	return v
}

func TestResolve(t *testing.T) {
	names := map[string]any{"A": List{{Value: "-y"}, {Value: Name("B")}}, "B": "pkg", "LOOP": Name("LOOP")}
	got := Resolve(Map{{Key: "args", Value: Name("A")}, {Key: "x", Value: Name("LOOP")}, {Key: "y", Value: Name("NOPE")}}, func(n string) (any, bool) {
		v, ok := names[n]
		return v, ok
	})
	want := map[string]any{"args": []any{"-y", "pkg"}, "x": Expr("LOOP"), "y": Expr("NOPE")}
	if !reflect.DeepEqual(plain(got), want) {
		t.Errorf("Resolve = %#v, want %#v", got, want)
	}
}

// Entries keep their order and the line they are written on; Plain gives data.
func TestLinesAndPlain(t *testing.T) {
	v, ok := ParseAt(Python, "{\n  'b': [1,\n    x],\n  'a': 2.5,\n}", 10, 0)
	m, isMap := v.(Map)
	if !ok || !isMap || len(m) != 2 || m[0].Key != "b" || m[0].Line != 11 || m[1].Key != "a" || m[1].Line != 13 {
		t.Fatalf("ParseAt = %#v", v)
	}
	if l := m[0].Value.(List); l[1].Line != 12 {
		t.Errorf("element line = %d, want 12", l[1].Line)
	}
	want := map[string]any{"b": []any{int64(1), map[string]any{ExprKey: "x"}}, "a": 2.5}
	if got := Plain(v); !reflect.DeepEqual(got, want) {
		t.Errorf("Plain = %#v, want %#v", got, want)
	}
	if got, ok := Get(v, "a"); !ok || got != Number("2.5") {
		t.Errorf("Get a = %#v, %v", got, ok)
	}
	if got, ok := Get(m[0].Value, "0"); !ok || got != Number("1") {
		t.Errorf("Get 0 = %#v, %v", got, ok)
	}
}

// A spread that resolves gives its entries; one that does not leaves the
// container open, and a key it may hold is Maybe.
func TestOpenContainers(t *testing.T) {
	v, _ := Parse(JavaScript, `{ a: 1, ...BASE, ...rest, b: 2, [k]: 3, c: new URL("u", base) }`)
	v = Resolve(v, func(n string) (any, bool) {
		if n == "BASE" {
			return Map{{Key: "z", Value: "base"}}, true
		}
		return nil, false
	})
	if !Open(v) {
		t.Fatalf("Open(%#v) = false", v)
	}
	for key, want := range map[string]struct {
		v   any
		how int
	}{
		"z": {Expr("[k]"), Maybe}, "a": {Expr("[k]"), Maybe}, "b": {Expr("[k]"), Maybe}, "nope": {Expr("[k]"), Maybe},
	} {
		if got, how := Lookup(v, key); got != want.v || how != want.how {
			t.Errorf("Lookup %s = %#v, %d; want %#v, %d", key, got, how, want.v, want.how)
		}
	}
	c, how := Lookup(v, "c")
	if first, _ := Get(c, "0"); how != Found || first != "u" || IsLiteral(c) || Text(c) != `new URL("u", base)` {
		t.Errorf("Lookup c = %#v, %d", c, how)
	}
	plain := Plain(v).(map[string]any)
	if plain["z"] != "base" || plain[ExprKey] == nil {
		t.Errorf("Plain = %#v", plain)
	}
}

func TestParseRejects(t *testing.T) {
	for _, text := range []string{"", "a = 1", "f("} {
		if _, ok := Parse(Python, text); ok {
			t.Errorf("Parse(%q) ok", text)
		}
	}
	if _, ok := Parse("rust", "[1]"); ok {
		t.Error("a list parsed in a language without a reader")
	}
	if v, ok := Parse("rust", `"a"`); !ok || v != "a" {
		t.Errorf("scalar in a language without a reader = %#v, %v", v, ok)
	}
}
