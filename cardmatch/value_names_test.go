// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"testing"

	"github.com/scanoss/reach/graphfrag"
)

// literalArgument is the LITERAL node of an argument written as text that
// reads as the string value.
func literalArgument(text, value string) graphfrag.GraphFragmentRawSource {
	encoded, _ := json.Marshal(value)
	return graphfrag.GraphFragmentRawSource{Type: srcLiteral, Value: text, Literal: encoded}
}

// An argument reads as the graph read it at the call, else at the other
// calls of the function when they agree.
func TestCallArgumentsValue(t *testing.T) {
	frag := &FragmentJSON{Functions: []FunctionJSON{{Key: "f", FilePath: "a.py"}}}
	for line, nodes := range map[int][]graphfrag.GraphFragmentRawSource{
		1: {literalArgument("A", "own"), {Type: "VALUE", Value: "skipped"}},
		2: {literalArgument("A", "near"), literalArgument("B", "b"), literalArgument("C", "c1")},
		3: {literalArgument("C", "c2")},
	} {
		frag.Anchors = append(frag.Anchors, graphfrag.GraphFragmentCallAnchor{
			Function: 0, Line: line, StartCol: 1, EndCol: 9, ArgumentSources: [][]graphfrag.GraphFragmentRawSource{nodes},
		})
	}
	literals := newFragmentLiterals(frag, &Frag{})
	site := &Site{Caller: "f", Col: 1, EndCol: 9, ColOK: true}
	arguments := literals.arguments(fileLine{"a.py", 1}, site, "")
	for text, want := range map[string]any{
		"A":       "own", // the call's own argument wins
		"B":       "b",   // written at another call of the function
		"C":       nil,   // the other calls disagree
		"MISSING": nil,
	} {
		if got, ok := arguments.value(text); got != want || ok != (want != nil) {
			t.Errorf("value(%s) = %#v, %v; want %#v", text, got, ok, want)
		}
	}
	if _, ok := literals.arguments(fileLine{"a.py", 1}, nil, "").value("B"); ok {
		t.Error("with no site, an argument of another call was read")
	}
}
