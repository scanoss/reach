// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT


package cardmatch

import (
	"reflect"
	"testing"

	"github.com/scanoss/reach/graphfrag"
)

// A bound value the matcher read from a constant is named in Finding.Constants; one written in
// the call is not.
func TestBindFromConstant(t *testing.T) {
	frag := pyFrag([]graphfrag.GraphFragmentImport{{Line: 1, Module: "hashlib"}},
		pyCall("hashlib.new", "hashlib.new", 5, Param{ParameterIndex: 0, ArgumentExpression: `"md5"`, ResolvedValue: `"md5"`}),
		pyCall("hashlib.new", "hashlib.new", 6, Param{ParameterIndex: 0, ArgumentExpression: "ALG", VariableName: "ALG", ResolvedValue: `"sha1"`}),
	)
	cards := cardsFrom(t, `
- rule: new
  match: {call: hashlib.new, args: {0: {bind: NAME, string: true}}}
`)
	got := map[int][]string{}
	for _, f := range matchCards(cards, newFrag(frag)) {
		got[f.Line] = f.Constants
	}
	want := map[int][]string{5: nil, 6: {"NAME"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("constants by line = %v, want %v", got, want)
	}
}
