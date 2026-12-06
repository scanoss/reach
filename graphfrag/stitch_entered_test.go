// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

// With EnteredComponents, the result says which components any route from
// the root's functions enters, over traversed, ambiguous and name_only edges,
// and which a call of the closure names even when the stitch refuses to
// traverse it. A component nothing calls is not entered.
func TestStitch_EnteredComponents(t *testing.T) {
	t.Parallel()
	app := Fragment{
		Component: componentA,
		Functions: []Function{{Signature: "com.acme.app.(Main).main#0"}, {Signature: "com.acme.app.(Main).unused#0"}},
		ExternalCalls: []ExternalCall{{
			Caller: "com.acme.app.(Main).main#0", TargetSignature: "org.bridge.(Bridge).run#0",
			Resolution: ResolutionExact, MethodName: "run", CallSite: 3,
		}},
	}
	bridge := Fragment{
		Component: componentB,
		Functions: []Function{{Signature: "org.bridge.(Bridge).run#0"}, {Signature: "org.bridge.(Bridge).idle#0"}},
		ExternalCalls: []ExternalCall{
			{
				Caller: "org.bridge.(Bridge).run#0", TargetSignature: "net.crypto.(Cipher).init#0",
				Resolution: ResolutionExact, MethodName: "init", CallSite: 5,
			},
			{
				// Never traversed, but it names a function of benign.
				Caller: "org.bridge.(Bridge).idle#0", TargetSignature: "net.crypto.(Benign).noop#0",
				Resolution: ResolutionUnknown, MethodName: "noop", CallSite: 9,
			},
		},
	}
	crypto := Fragment{
		Component: componentC,
		Functions: []Function{{Signature: "net.crypto.(Cipher).init#0"}},
	}
	benign := Fragment{
		Component: componentE,
		Functions: []Function{{Signature: "net.crypto.(Benign).noop#0"}},
	}
	untouched := Fragment{
		Component: componentD,
		Functions: []Function{{Signature: "net.crypto.(Other).call#0"}},
	}
	deps := DependencyGraph{componentA: {componentB, componentD}, componentB: {componentC, componentE}}
	fragments := map[ComponentKey]Fragment{componentA: app, componentB: bridge, componentC: crypto, componentD: untouched, componentE: benign}

	res, err := StitchWithOptions(componentA, deps, fragments, StitchOptions{EntryRootedOnly: true, EnteredComponents: true})
	if err != nil {
		t.Fatal(err)
	}
	for component, want := range map[ComponentKey]bool{componentB: true, componentC: true, componentE: true, componentD: false} {
		if got := res.Entered(component); got != want {
			t.Errorf("Entered(%v) = %v, want %v", component, got, want)
		}
	}

	// Without the option nothing was computed, and every component may be
	// entered.
	res, err = StitchWithOptions(componentA, deps, fragments, StitchOptions{EntryRootedOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Entered(componentD) {
		t.Error("Entered without EnteredComponents = false, want true")
	}
}
