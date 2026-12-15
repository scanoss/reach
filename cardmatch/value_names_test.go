// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/literal"
)

// literalNode is a LITERAL node: an argument's own literal when name is
// "", else the literal a name holds; no text: a name whose value is not known.
func literalNode(name, text string, line, col int, held ...graphfrag.GraphFragmentRawSource) graphfrag.GraphFragmentRawSource {
	node := graphfrag.GraphFragmentRawSource{Type: srcLiteral, Name: name, Value: text, SourceNodes: held}
	if line != 0 {
		node.Location = &graphfrag.GraphFragmentSourceLoc{Line: line, Col: col}
	}
	return node
}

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
	literals := newFragmentLiterals(frag, fr)
	site := &Site{Caller: "f", Col: 1, EndCol: 9, ColOK: true}
	names := literals.names(literal.Python, fileLine{"a.py", 1}, site)
	for name, want := range map[string]any{
		"A":       "own", // the call's own reading wins
		"B":       "b",   // held at another call of the function
		"GONE":    nil,   // read at the call, not known there
		"C":       nil,   // the other calls disagree
		"MISSING": nil,
	} {
		if got, ok := names.resolve(name); got != want || ok != (want != nil) {
			t.Errorf("resolve(%s) = %#v, %v; want %#v", name, got, ok, want)
		}
	}
	if _, ok := literals.names(literal.Python, fileLine{"a.py", 1}, nil).resolve("B"); ok {
		t.Error("with no site, a name of another call resolved")
	}
}

// Text written at a call is placed inside the literal argument that holds it.
func TestCallNamesLocate(t *testing.T) {
	frag, fr := namesFragment(map[int][]graphfrag.GraphFragmentRawSource{
		1: {literalNode("", "{'a': 1,\n     'b': ['x']}", 2, 5)},
		5: {literalNode("", "['y']", 5, 5)},
	})
	literals := newFragmentLiterals(frag, fr)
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
	} {
		names := literals.names(literal.Python, fileLine{"a.py", tc.at}, &Site{Caller: "f", Col: 1, EndCol: 9, ColOK: true})
		if line, col := names.locate(tc.text); line != tc.line || col != tc.col {
			t.Errorf("locate(%q) from line %d = %d:%d, want %d:%d", tc.text, tc.at, line, col, tc.line, tc.col)
		}
	}
}

// The anchors of a fragment are decoded once, whoever asks.
func TestCallAnchorsDecodedOnce(t *testing.T) {
	raw, err := json.Marshal([]graphfrag.GraphFragmentCallAnchor{{Line: 3}})
	if err != nil {
		t.Fatal(err)
	}
	frag, fr := &FragmentJSON{CallAnchors: raw}, &Frag{}
	first := fr.callAnchors(frag)
	frag.CallAnchors = []byte(`[]`)
	if again := fr.callAnchors(frag); len(first) != 1 || !reflect.DeepEqual(first, again) {
		t.Errorf("anchors = %v, then %v", first, again)
	}
}

// A fragment read from JSON gives the reader of literals only the anchors
// that carry one, unless the anchors were decoded already.
func TestLiteralAnchors(t *testing.T) {
	raw, err := json.Marshal([]graphfrag.GraphFragmentCallAnchor{
		{Line: 1},
		{Line: 2, ArgumentSources: [][]graphfrag.GraphFragmentRawSource{{literalNode("", "[1]", 2, 5)}}},
		{Line: 3, ArgumentSources: [][]graphfrag.GraphFragmentRawSource{{{Type: "VALUE", Value: "1"}}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	frag := &FragmentJSON{CallAnchors: raw}
	if got := (&Frag{}).literalAnchors(frag); len(got) != 1 || got[0].Line != 2 {
		t.Errorf("anchors with a literal = %+v", got)
	}
	decoded := &Frag{}
	decoded.callAnchors(frag)
	if got := decoded.literalAnchors(frag); len(got) != 3 {
		t.Errorf("anchors once decoded = %d, want all 3", len(got))
	}
	if got := (&Frag{}).literalAnchors(&FragmentJSON{CallAnchors: []byte(`[{"line": 1}]`)}); got != nil {
		t.Errorf("anchors of a fragment with no literal = %+v", got)
	}
}
