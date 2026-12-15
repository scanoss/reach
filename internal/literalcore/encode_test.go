// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

import (
	"reflect"
	"testing"
)

// Every kind of value, its order, places and spreads, survives Encode and Decode.
func TestEncodeRoundTrip(t *testing.T) {
	values := []any{
		nil, "", "text", true, false, Number("0x1F"), Name("A"), Expr("a + b"),
		List{}, Map{},
		List{{Value: "a", Line: 3, Col: 9}, {Value: Name("REST"), Spread: true, Text: "*REST"}, {Value: nil}},
		Map{
			{Key: "b", Value: Number("1"), Line: 2, Col: 4},
			{Key: "a", Value: List{{Value: Map{}, Text: "[{}]"}}},
			{KeyExpr: "key()", Value: Expr("v")},
			{Value: Name("BASE"), Spread: true},
		},
		Call{Text: "Make(1, k=[2])", Args: List{{Value: Number("1")}}, Kwargs: Map{{Key: "k", Value: List{{Value: Number("2")}}}}},
		Call{Text: "Make()", Args: List{}, Kwargs: Map{}},
	}
	for _, want := range values {
		encoded, err := Encode(want)
		if err != nil {
			t.Fatalf("Encode(%#v): %v", want, err)
		}
		got, err := Decode(encoded)
		if err != nil {
			t.Fatalf("Decode(%s): %v", encoded, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("round trip of %#v = %#v (%s)", want, got, encoded)
		}
	}
	if _, err := Encode(struct{}{}); err == nil {
		t.Error("Encode of an unknown type gave no error")
	}
	for _, bad := range []string{`{}`, `3`, `[1]`, `{"list":[{"v":{}}]}`} {
		if _, err := Decode([]byte(bad)); err == nil {
			t.Errorf("Decode(%s) gave no error", bad)
		}
	}
}
