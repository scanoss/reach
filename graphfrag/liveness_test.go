// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

// What runs: entry points, functions nothing calls that the producer did not
// judge dead (a dispatch target, a decorated or mentioned function), and
// everything they call. A dead function and what only it calls do not run.
func TestLiveFunctions(t *testing.T) {
	frag := &Fragment{
		EntryKinds:     map[string]string{"app.main": RootKindMain},
		DeadIfUncalled: map[string]bool{"app.dead": true},
		Functions: []Function{
			{Signature: "app.main"}, {Signature: "app.helper"}, {Signature: "app.dead"},
			{Signature: "app.onlyFromDead"}, {Signature: "app.(Plugin).format"}, {Signature: "app.fromPlugin"},
			// Two methods calling each other (super() resolved to a sibling):
			// no outside caller, but a base type may dispatch to either.
			{Signature: "app.(A).clean", DeclaringType: "A"}, {Signature: "app.(B).clean", DeclaringType: "B"},
		},
		InternalEdges: []InternalEdge{
			{Caller: "app.main", Callee: "app.helper"},
			{Caller: "app.dead", Callee: "app.onlyFromDead"},
			{Caller: "app.(Plugin).format", Callee: "app.fromPlugin"},
			{Caller: "app.(A).clean", Callee: "app.(B).clean"},
			{Caller: "app.(B).clean", Callee: "app.(A).clean"},
		},
	}
	live, ok := LiveFunctions(frag)
	if !ok {
		t.Fatal("not judged")
	}
	for fn, want := range map[string]bool{
		"app.main": true, "app.helper": true, "app.(Plugin).format": true, "app.fromPlugin": true,
		"app.(A).clean": true, "app.(B).clean": true,
		"app.dead": false, "app.onlyFromDead": false,
	} {
		if live[fn] != want {
			t.Errorf("live[%s] = %v, want %v", fn, live[fn], want)
		}
	}

	// No judgement without entry kinds, the dead-code data, or an entry point.
	for name, f := range map[string]*Fragment{
		"no entry kinds": {DeadIfUncalled: map[string]bool{}, Functions: frag.Functions},
		"no dead data":   {EntryKinds: frag.EntryKinds, Functions: frag.Functions},
		"no entry point": {EntryKinds: map[string]string{}, DeadIfUncalled: map[string]bool{}, Functions: frag.Functions},
	} {
		if _, ok := LiveFunctions(f); ok {
			t.Errorf("%s: judged", name)
		}
	}
}
