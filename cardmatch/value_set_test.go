// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import "testing"

// A Java getter, enum accessor or concatenation folded to a finite set
// (callgraph's foldJavaValueSets) is an EXPRESSION, not a variable OpenGrep
// constant-propagates: a not_assigned_string_literal constraint still holds
// on it, so the generic finding a closure expansion anchors on is kept. A
// local every assignment of which is a literal stays excluded.
func TestStartsWithQuoteValueChild_ValueSet(t *testing.T) {
	t.Parallel()
	set := []string{`"HmacSHA256"`, `"HmacSHA384"`}
	if startsWithQuoteValueChild([]SourceNode{{Type: "EXPRESSION", Value: "alg.getJcaName()", MayValues: set, MayValuesExhaustive: true}}) {
		t.Error("a folded value set reads as an assigned string literal")
	}
	if !startsWithQuoteValueChild([]SourceNode{{Type: strVariable, Name: "alg", MayValues: set, MayValuesExhaustive: true}}) {
		t.Error("a local assigned only literals no longer reads as one")
	}
}
