// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"testing"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/literal"
)

// namesFragment is a fragment of one function f with a call per line, each
// with the given nodes on its one argument.
func namesFragment(calls map[int][]graphfrag.GraphFragmentRawSource) (*FragmentJSON, *Frag) {
	frag := &FragmentJSON{Functions: []FunctionJSON{{Key: "f", FilePath: "a.py"}}}
	for line, nodes := range calls {
		frag.Anchors = append(frag.Anchors, graphfrag.GraphFragmentCallAnchor{
			Function: 0, Line: line, StartCol: 1, EndCol: 9, ArgumentSources: [][]graphfrag.GraphFragmentRawSource{nodes},
		})
	}
	return frag, &Frag{}
}

func TestCallNamesResolve(t *testing.T) {
	frag, fr := namesFragment(map[int][]graphfrag.GraphFragmentRawSource{
		1: {literalNode("", "", 1, 5, literalNode("A", `"own"`, 9, 5), literalNode("GONE", "", 0, 0))},
		2: {literalNode("", "", 2, 5, literalNode("A", `"near"`, 8, 5), literalNode("B", `"b"`, 7, 5), literalNode("GONE", `"g"`, 6, 5), literalNode("C", `"c1"`, 5, 5))},
		3: {literalNode("", "", 3, 5, literalNode("C", `"c2"`, 4, 5)), {Type: "VALUE", Value: "skipped"}},
	})
	literals := newFragmentLiterals(frag, fr, nil)
	site := &Site{Caller: "f", Col: 1, EndCol: 9, ColOK: true}
	names := literals.names(literal.Python, fileLine{"a.py", 1}, site)
	for name, want := range map[string]any{
		"A":       "own", // the call's own reading wins
		"B":       "b",   // held at another call of the function
		"GONE":    nil,   // read at the call, not known there
		"C":       nil,   // the other calls disagree
		"MISSING": nil,
	} {
		if got, ok, changed := names.resolve(name); got != want || ok != (want != nil) || changed != (name == "GONE") {
			t.Errorf("resolve(%s) = %#v, %v, %v; want %#v", name, got, ok, changed, want)
		}
	}
	if _, ok, _ := literals.names(literal.Python, fileLine{"a.py", 1}, nil).resolve("B"); ok {
		t.Error("with no site, a name of another call resolved")
	}
}

// Text written at a call is placed inside the literal argument that holds it.
func TestCallNamesLocate(t *testing.T) {
	frag, fr := namesFragment(map[int][]graphfrag.GraphFragmentRawSource{
		1: {literalNode("", "{'a': 1,\n     'b': ['x']}", 2, 5)},
		5: {literalNode("", "['y']", 5, 5)},
		7: {literalNode("", "['z', ['z']]", 7, 5)},
	})
	literals := newFragmentLiterals(frag, fr, nil)
	for _, tc := range []struct {
		text      string
		at        int
		line, col int
	}{
		{"{'a': 1,\n     'b': ['x']}", 1, 2, 5},
		{"['x']", 1, 3, 11},
		{"['y']", 5, 5, 5},
		{"['y']", 1, 5, 5}, // written at another call of the function
		{"other", 1, 1, 0},
		{"['z', ['z']]", 7, 7, 5},
		{"['z']", 7, 7, 11},
		{"'z'", 7, 7, 0}, // written twice: in neither place
	} {
		names := literals.names(literal.Python, fileLine{"a.py", tc.at}, &Site{Caller: "f", Col: 1, EndCol: 9, ColOK: true})
		if line, col := names.locate(tc.text); line != tc.line || col != tc.col {
			t.Errorf("locate(%q) from line %d = %d:%d, want %d:%d", tc.text, tc.at, line, col, tc.line, tc.col)
		}
	}
}
