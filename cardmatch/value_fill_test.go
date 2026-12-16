// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"reflect"
	"testing"

	"github.com/scanoss/reach/literal"
)

func TestFillField(t *testing.T) {
	spec := &valueSpec{names: map[string]bool{"COMMAND": true, "ARGS": true, "PORT": true, "ON": true, "URL": true, "EMPTY": true, "NONE": true}}
	vars := cells{
		"COMMAND": cellOf("npx"), "ARGS": cellOf(literal.List{{Value: "-y"}, {Value: literal.Name("pkg")}}),
		"PORT": cellOf(literal.Number("8080")), "ON": cellOf(true), "URL": cellOf(literal.Expr("base + path")),
		"EMPTY": cellOf(""), "NONE": cellOf(nil), "BOUND": cellOf("as read"),
	}
	texts := map[string]string{"BOUND": `"as written"`}
	for _, tc := range []struct {
		field string
		want  any // nil: the field is left out
	}{
		{"$COMMAND", "npx"},
		{"$ARGS", []any{"-y", map[string]any{"$expr": "pkg"}}},
		{"$PORT", int64(8080)},
		{"$ON", true},
		{"$URL", nil},
		{"$URL.expr", "base + path"},
		{"$COMMAND.expr", nil},
		{"$EMPTY", nil},
		{"$NONE", nil},
		{"$MISSING", nil},
		{"$BOUND.expr", nil},
		{"run $COMMAND on $PORT ($ON)", "run npx on 8080 (true)"},
		{"$COMMAND at $BOUND", "npx at as written"},
		{"at $URL.expr", "at base + path"},
		{"run $ARGS", nil},
		{"run $URL", nil},
		{"run $MISSING.expr", nil},
	} {
		got, ok := spec.fillField(templateOf(tc.field), vars, texts)
		if !ok {
			got = nil
		}
		if !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%q = %#v, want %#v", tc.field, got, tc.want)
		}
	}
}

// A field that reads no variable of the spec keeps what the matcher filled.
func TestFillKeepsOtherFields(t *testing.T) {
	spec := &valueSpec{names: map[string]bool{"COMMAND": true}}
	template, filled := &OMap{}, &OMap{}
	for _, field := range [][2]string{{"kind", "launch"}, {"callee", "$BOUND"}, {"command", "$COMMAND"}, {"unset", "$OTHER"}} {
		template.Set(field[0], field[1])
	}
	filled.Set("kind", "launch")
	filled.Set("callee", "as filled")
	filled.Set("command", "$COMMAND")
	got := metadataFields(spec.fill(template, filled, cells{"COMMAND": cellOf("npx")}, nil))
	want := map[string]any{"kind": "launch", "callee": "as filled", "command": "npx"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("fill = %#v, want %#v", got, want)
	}
}
