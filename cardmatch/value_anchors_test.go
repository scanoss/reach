// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scanoss/reach/graphfrag"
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
		{Line: 2, Raw: `f("]]\"[{")`, ArgumentSources: [][]graphfrag.GraphFragmentRawSource{
			{{Type: "VALUE", Value: `[["LITERAL\\"`}},
			{{Type: "VALUE", Value: "}"}, literalNode("", `["]", A]`, 2, 5, literalNode("A", `"\"["`, 1, 5))},
		}},
		{Line: 3, ArgumentSources: [][]graphfrag.GraphFragmentRawSource{{{Type: "VALUE", Value: "1"}}}},
		{Line: 4, ArgumentSources: [][]graphfrag.GraphFragmentRawSource{{literalNode("", "[1]", 4, 5)}}},
	})
	if err != nil {
		t.Fatal(err)
	}
	frag := &FragmentJSON{CallAnchors: raw}
	var all []graphfrag.GraphFragmentCallAnchor
	if err := json.Unmarshal(raw, &all); err != nil {
		t.Fatal(err)
	}
	if got := (&Frag{}).literalAnchors(frag, nil); !reflect.DeepEqual(got, []graphfrag.GraphFragmentCallAnchor{all[1], all[3]}) {
		t.Errorf("anchors with a literal = %+v", got)
	}
	line4 := func(_, line int) bool { return line == 4 }
	if got := (&Frag{}).literalAnchors(frag, line4); !reflect.DeepEqual(got, []graphfrag.GraphFragmentCallAnchor{all[3]}) {
		t.Errorf("anchors asked for = %+v", got)
	}
	decoded := &Frag{}
	decoded.callAnchors(frag)
	if got := decoded.literalAnchors(frag, nil); len(got) != 4 {
		t.Errorf("anchors once decoded = %d, want all 4", len(got))
	}
	if got := (&Frag{}).literalAnchors(&FragmentJSON{CallAnchors: []byte(`[{"line": 1}]`)}, nil); got != nil {
		t.Errorf("anchors of a fragment with no literal = %+v", got)
	}
}
