// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

import (
	"reflect"
	"testing"
)

func TestLookup(t *testing.T) {
	open := Map{{Key: "a", Value: "1"}, {Spread: true, Value: Expr("rest")}, {Key: "b", Value: "2"}, {KeyExpr: "[k]", Value: "3"}}
	call := Call{Text: `f("u", mode=1)`, Args: List{{Value: "u"}}, Kwargs: Map{{Key: "mode", Value: Number("1")}}}
	for _, tc := range []struct {
		name string
		in   any
		key  string
		want any
		how  Presence
	}{
		{"map key", Map{{Key: "a", Value: "1"}}, "a", "1", Found},
		{"last write wins", Map{{Key: "a", Value: "1"}, {Key: "a", Value: "2"}}, "a", "2", Found},
		{"map without key", Map{{Key: "a", Value: "1"}}, "b", nil, Missing},
		{"key before an unknown part", open, "a", Expr("[k]"), Maybe},
		{"key not written in an open map", open, "z", Expr("[k]"), Maybe},
		{"key after a spread", Map{{Spread: true, Value: Expr("rest")}, {Key: "b", Value: "2"}}, "b", "2", Found},
		{"list index", List{{Value: "x"}, {Value: "y"}}, "1", "y", Found},
		{"list out of range", List{{Value: "x"}}, "3", nil, Missing},
		{"list negative", List{{Value: "x"}}, "-1", nil, Missing},
		{"list key", List{{Value: "x"}}, "a", nil, Missing},
		{"list after a spread", List{{Value: "x"}, {Spread: true, Value: Name("more")}, {Value: "y"}}, "2", Expr("more"), Maybe},
		{"call positional", call, "0", "u", Found},
		{"call keyword", call, "mode", Number("1"), Found},
		{"scalar", "text", "0", nil, Missing},
	} {
		if got, how := Lookup(tc.in, tc.key); got != tc.want || how != tc.how {
			t.Errorf("%s: Lookup = %#v, %d; want %#v, %d", tc.name, got, how, tc.want, tc.how)
		}
	}
}

func TestResolve(t *testing.T) {
	names := map[string]any{
		"A": List{{Value: "-y"}, {Value: Name("B")}}, "B": "pkg", "LOOP": Name("LOOP"),
		"BASE": Map{{Key: "z", Value: "base"}},
	}
	resolve := func(name string) (any, bool) {
		v, ok := names[name]
		return v, ok
	}
	for _, tc := range []struct {
		name     string
		in, want any
	}{
		{"nested names", Map{{Key: "args", Value: Name("A")}}, Map{{Key: "args", Value: List{{Value: "-y"}, {Value: "pkg"}}}}},
		{"a name that holds itself", Name("LOOP"), Expr("LOOP")},
		{"unknown name", List{{Value: Name("NOPE")}}, List{{Value: Expr("NOPE")}}},
		{"spread of a known map", Map{{Spread: true, Value: Name("BASE")}}, Map{{Key: "z", Value: "base"}}},
		{"spread of another kind", List{{Spread: true, Value: Name("BASE")}}, List{{Spread: true, Value: Expr("")}}},
		{"spread of an unknown name", Map{{Spread: true, Value: Name("rest")}}, Map{{Spread: true, Value: Expr("rest")}}},
		{"call arguments", Call{Text: "f(B)", Args: List{{Value: Name("B")}}}, Call{Text: "f(B)", Args: List{{Value: "pkg"}}, Kwargs: Map{}}},
	} {
		if got := Resolve(tc.in, resolve); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: Resolve = %#v, want %#v", tc.name, got, tc.want)
		}
	}
}

func TestPlain(t *testing.T) {
	in := Map{
		{Key: "n", Value: Number("1")}, {Key: "f", Value: Number("2.5")}, {Key: "hex", Value: Number("0x10")},
		{Key: "list", Value: List{{Value: "a"}, {Value: Name("x")}, {Value: nil}, {Value: true}}},
		{Key: "call", Value: Call{Text: "f()"}},
		{Spread: true, Value: Expr("rest")},
	}
	want := map[string]any{
		"n": int64(1), "f": 2.5, "hex": int64(16),
		"list":  []any{"a", map[string]any{"$expr": "x"}, nil, true},
		"call":  map[string]any{"$expr": "f()"},
		"$expr": "rest",
	}
	if got := Plain(in); !reflect.DeepEqual(got, want) {
		t.Errorf("Plain = %#v, want %#v", got, want)
	}
}

func TestIsLiteralAndText(t *testing.T) {
	for _, tc := range []struct {
		in      any
		literal bool
		text    string
	}{
		{"s", true, ""}, {nil, true, ""}, {List{}, true, ""}, {Map{}, true, ""}, {Number("1"), true, ""},
		{Name("x"), false, "x"}, {Expr("a.b"), false, "a.b"}, {Call{Text: "f()"}, false, "f()"},
	} {
		if IsLiteral(tc.in) != tc.literal || Text(tc.in) != tc.text {
			t.Errorf("%#v: IsLiteral = %v, Text = %q", tc.in, IsLiteral(tc.in), Text(tc.in))
		}
	}
}
