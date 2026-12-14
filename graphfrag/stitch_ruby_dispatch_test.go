// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

func TestRubyExactDispatch(t *testing.T) {
	const (
		entry = "lib.(Router).run#0"
		a     = "lib.(A).read#1"
		b     = "lib.(B).read#2"
		sink  = "lib.(A).finish#0"
	)
	left := InternalEdge{Caller: entry, Callee: a, Resolution: ResolutionExact, MethodName: "read", Arity: 1, CallSite: 9, StartCol: 3, EndCol: 15}
	right := left
	right.Callee, right.Arity, right.EndLine = b, 2, 9
	next := InternalEdge{Caller: a, Callee: sink, CallSite: 22, Resolution: ResolutionExact}
	alternate := left
	alternate.StartCol, alternate.EndCol = 18, 30
	multi := right
	multi.EndLine = 10
	missing := left
	missing.StartCol = 0
	other := right
	other.Caller = b
	strict := StitchOptions{AmbiguousDispatchUnknown: true}
	typed := StitchOptions{AmbiguousDispatchUnknown: true, AmbiguousDispatchAsTyped: true}
	for _, tc := range []struct {
		name, ecosystem    string
		opts               StitchOptions
		edges              []InternalEdge
		ambiguous, unknown bool
	}{
		{"different declared arities", "ruby", strict, []InternalEdge{left, right, left}, true, true},
		{"independent path", "ruby", strict, []InternalEdge{left, right, alternate}, true, false},
		{"duplicates", "ruby", strict, []InternalEdge{left, left}, false, false},
		{"separate expressions", "ruby", strict, []InternalEdge{right, alternate}, false, false},
		{"different end lines", "ruby", strict, []InternalEdge{left, multi}, false, false},
		{"missing position", "ruby", strict, []InternalEdge{missing, right}, false, false},
		{"different callers", "ruby", strict, []InternalEdge{left, other}, false, false},
		{"disabled", "ruby", StitchOptions{}, []InternalEdge{left, right}, false, false},
		{"as typed", "ruby", typed, []InternalEdge{left, right}, false, false},
		{"other ecosystem", "go", strict, []InternalEdge{left, right}, false, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := Fragment{
				Component: componentA, Functions: []Function{{Signature: "main"}},
				ExternalCalls: []ExternalCall{{Caller: "main", TargetSignature: entry, Resolution: ResolutionExact}},
			}
			dep := Fragment{
				Component: componentC, GraphAlgoVersion: GraphAlgoVersionFor(tc.ecosystem),
				Functions:        []Function{{Signature: entry}, {Signature: a}, {Signature: b}, {Signature: sink}},
				InternalEdges:    append(tc.edges, next),
				CryptoOperations: []CryptoOperation{{Function: sink, FindingID: "result", RuleID: "rule.example"}},
			}
			fragments := map[ComponentKey]Fragment{componentA: root, componentC: dep}
			opts := tc.opts
			opts.EntryRootedOnly = true
			res, err := StitchWithOptions(componentA, DependencyGraph{componentA: {componentC}}, fragments, opts)
			if err != nil {
				t.Fatal(err)
			}
			verdicts := res.ToCallgraphExport(componentA, ScanMeta{Ecosystem: tc.ecosystem}).FindingGraphs
			if len(verdicts) != 1 {
				t.Fatalf("expected a single finding, got %v", verdicts)
			}
			want, reason := ReachabilityReachable, ""
			if tc.unknown {
				want, reason = ReachabilityUnknown, UnresolvedReasonAmbiguousDispatch
			}
			if got := verdicts[0]; got.Reachability != want || got.UnresolvedReason != reason {
				t.Errorf("got %q (%q), want %q (%q)", got.Reachability, got.UnresolvedReason, want, reason)
			}
			if tc.ambiguous {
				if len(res.Suppressed) != 1 || res.Suppressed[0].Reason != SuppressReasonAmbiguousDispatch || len(res.Suppressed[0].CandidateFrames) != 2 {
					t.Errorf("expected one ambiguous site with two distinct methods, got %+v", res.Suppressed)
				}
			} else if len(res.Suppressed) != 0 {
				t.Errorf("unexpected suppression: %+v", res.Suppressed)
			}
		})
	}
}

func TestRubyInternalEdgeEndLine(t *testing.T) {
	doc := GraphFragmentExport{
		Functions:            []GraphFragmentFunction{{Key: "caller"}, {Key: "callee"}},
		CompactInternalEdges: []GraphFragmentCompactEdge{{Caller: 0, Callee: 1, Line: 3, EndLine: 5}},
	}
	frag := doc.ToFragment(componentC)
	if got := frag.InternalEdges[0].EndLine; got != 5 {
		t.Fatalf("compact end line = %d, want 5", got)
	}
	raw, err := EncodeFragment(frag)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeFragment(componentC, raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := decoded.InternalEdges[0].EndLine; got != 5 {
		t.Errorf("round trip end line = %d, want 5", got)
	}
}
