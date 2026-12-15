// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scanoss/reach/internal/literalcore"
	"github.com/scanoss/reach/literal"
)

func TestCallValuesLookup(t *testing.T) {
	at := fileLine{"app.py", 3}
	encoded, err := literalcore.Encode(literal.List{{Value: "-y", Line: 1, Col: 9}})
	if err != nil {
		t.Fatal(err)
	}
	literals := newFragmentLiterals(&FragmentJSON{}, &Frag{})
	literals.byLine[at] = []*callLiterals{{byText: map[string]json.RawMessage{"ARGS": encoded}}}
	call := &callValues{
		arguments: literals.arguments(at, nil, literal.Python), lang: literal.Python,
		texts:  map[string]string{"A": "ARGS", "S": `"text"`, "E": "load()", "G": `"quoted"`, "BAD": "a b", "NONE": pyNone, "EMPTY": ""},
		groups: map[string]bool{"G": true},
		read:   map[string]cell{},
	}
	for name, want := range map[string]any{
		"S": "text", "E": literal.Expr("load()"), "G": `"quoted"`, "BAD": literal.Expr("a b"), "NONE": nil, "EMPTY": nil, "MISSING": nil,
	} {
		got, ok := call.lookup(name)
		var value any
		switch {
		case !ok:
		case got.literal:
			value = got.value
		default:
			value = literal.Expr(got.source)
		}
		if value != want {
			t.Errorf("%s = %#v, want %#v", name, value, want)
		}
	}
	got, _ := call.lookup("A")
	if want := (literal.List{{Value: "-y", Line: 1, Col: 9}}); !reflect.DeepEqual(got.value, want) {
		t.Errorf("a name resolved = %#v, want %#v", got.value, want)
	}
}
