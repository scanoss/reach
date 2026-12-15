// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

import (
	"reflect"
	"testing"
)

// shape is v with its maps and lists as Go maps and slices, a spread under
// "...", its other parts kept.
func shape(v any) any {
	switch x := v.(type) {
	case Map:
		out := map[string]any{}
		for _, e := range x {
			if e.Spread {
				e.Key = "..."
			}
			out[e.Key] = shape(e.Value)
		}
		return out
	case List:
		out := []any{}
		for _, e := range x {
			out = append(out, shape(e.Value))
		}
		return out
	default:
		return v
	}
}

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
		{`b"raw"`, Expr(`b"raw"`)},
		{`f"x{y}"`, Expr(`f"x{y}"`)},
		{`{"math": {"command": "python", "args": [ARG, 1, -2.5, True, None]}, **rest}`,
			map[string]any{"math": map[string]any{"command": "python", "args": []any{Name("ARG"), Number("1"), Number("-2.5"), true, nil}}, "...": Name("rest")}},
		{`Spec("a", mode=[1])`, Call{Text: `Spec("a", mode=[1])`, Args: List{{Value: "a", Line: 1}}, Kwargs: Map{{Key: "mode", Value: List{{Value: Number("1"), Line: 1}}, Line: 1, Text: "[1]"}}}},
		{`Spec(*parts)`, Expr(`Spec(*parts)`)},
		{"{\n  'url': os.environ['U'],  # comment\n}", map[string]any{"url": Expr("os.environ['U']")}},
		{`dict(command="uvx", args=["x"])`, map[string]any{"command": "uvx", "args": []any{"x"}}},
		{`ARGS`, Name("ARGS")},
	} {
		got, ok := ParseAt(Python, tc.text, 1, 0)
		if got = shape(got); !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseAt(%q) = %#v, %v; want %#v", tc.text, got, ok, tc.want)
		}
	}
}

// Strings decode as Python does: an unknown escape keeps its backslash, and a
// named escape or a lone surrogate is not read.
func TestParsePythonStrings(t *testing.T) {
	for _, tc := range []struct {
		text string
		want any
	}{
		{`'a\d\n'`, "a\\d\n"},
		{`'it\'s'`, "it's"},
		{`"it\"s"`, `it"s`},
		{`'\0\1\101\777'`, "\x00\x01Aǿ"},
		{`'\8'`, `\8`},
		{`'\x41B\U0001F600'`, "AB\U0001F600"},
		{"'''a\nb\\t'''", "a\nb\t"},
		{"'a\\\nb'", "ab"},
		{"'''a\r\nb'''", "a\nb"},
		{`r'\d\''`, `\d\'`},
		{`f"{{x}}"`, "{x}"},
		{`rf'{{\d}}'`, `{\d}`},
		{`'\N{EM DASH}'`, Expr(`'\N{EM DASH}'`)},
		{`'\ud800'`, Expr(`'\ud800'`)},
		{`f"{x}"`, Expr(`f"{x}"`)},
		{`b'x'`, Expr(`b'x'`)},
		{`f'a\{{b'`, `a\{b`},
		{`f'\}}'`, `\}`},
		{`f'\x7b\x7b'`, "{{"},
		{`'\400'`, "\u0100"},
		{"'a\\\rb'", "ab"},
		{`'\x4'`, Expr(`'\x4'`)},
		{`'\U00110000'`, Expr(`'\U00110000'`)},
		{`r'\''`, Expr(`r'\''`)},
	} {
		got, ok := ParseAt(Python, tc.text, 1, 0)
		if got = shape(got); !ok || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("ParseAt(%q) = %#v, %v; want %#v", tc.text, got, ok, tc.want)
		}
	}
}

// Entries keep their order and where they are written.
func TestParseAtPositions(t *testing.T) {
	v, ok := ParseAt(Python, "{\n  'b': [1,\n    x],\n  'a': 2.5,\n}", 10, 5)
	want := Map{
		{Key: "b", Line: 11, Col: 3, Text: "[1,\n    x]", Value: List{{Value: Number("1"), Line: 11, Col: 9}, {Value: Name("x"), Line: 12, Col: 5}}},
		{Key: "a", Line: 13, Col: 3, Value: Number("2.5")},
	}
	if !ok || !reflect.DeepEqual(v, want) {
		t.Errorf("ParseAt = %#v, %v; want %#v", v, ok, want)
	}
	v, _ = ParseAt(Python, `["a", "b"]`, 3, 7)
	if want := (List{{Value: "a", Line: 3, Col: 8}, {Value: "b", Line: 3, Col: 13}}); !reflect.DeepEqual(v, want) {
		t.Errorf("first-line columns = %#v, want %#v", v, want)
	}
}

func TestParseAtRejects(t *testing.T) {
	for _, text := range []string{"", "a = 1", "f("} {
		if _, ok := ParseAt(Python, text, 1, 0); ok {
			t.Errorf("ParseAt(%q) ok", text)
		}
	}
	for _, tc := range []struct {
		text string
		want any
		ok   bool
	}{
		{`[1]`, nil, false}, {`"a"`, "a", true}, {`'a'`, nil, false}, {`1.5`, Number("1.5"), true}, {`true`, true, true},
	} {
		if got, ok := ParseAt("other", tc.text, 1, 0); got != tc.want || ok != tc.ok {
			t.Errorf("a language without a reader: ParseAt(%q) = %#v, %v", tc.text, got, ok)
		}
	}
}

func TestUnpacked(t *testing.T) {
	if got, ok := Unpacked(Python, " **options"); !ok || got != "options" {
		t.Errorf("Unpacked = %q, %v", got, ok)
	}
	for _, tc := range [][2]string{{Python, "options"}, {"other", "**options"}} {
		if _, ok := Unpacked(tc[0], tc[1]); ok {
			t.Errorf("Unpacked(%q, %q) reads as unpacked", tc[0], tc[1])
		}
	}
}
