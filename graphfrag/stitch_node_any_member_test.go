// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

// nodeAnyMemberFinding stitches app -> web, where web builds the value its
// default export returns with a computed write (express's
// `methods.forEach(m => { app[m] = function () {..} })`) and the function
// it writes holds the finding. The application calls `web().get(..)`;
// webExports is what web's fragment lists.
func nodeAnyMemberFinding(t *testing.T, webExports map[string]string) ExportFindingGraph {
	t.Helper()
	app := ComponentKey{Purl: "pkg:npm/app", Version: "1.0.0"}
	web := ComponentKey{Purl: "pkg:npm/web", Version: "4.17.1"}
	fragments := map[ComponentKey]Fragment{
		app: {
			Component: app, GraphAlgoVersion: GraphAlgoVersionNode,
			Functions: []Function{{Signature: "app/index.<module>"}},
			ExternalCalls: []ExternalCall{
				{Caller: "app/index.<module>", TargetSignature: "web.default", Resolution: ResolutionExact, MethodName: "default", CallSite: 2},
				{Caller: "app/index.<module>", TargetSignature: "web.(default()).get", Resolution: ResolutionExact, MethodName: "get", CallSite: 3},
			},
			EntryKinds: map[string]string{"app/index.<module>": RootKindMain},
		},
		web: {
			Component: web, Module: "web", GraphAlgoVersion: GraphAlgoVersionNode,
			Functions: []Function{
				{Signature: "web/lib/web.createApplication"},
				{Signature: "web/lib/application.<anonymous>@473:17"},
				{Signature: "web/lib/application.get"},
			},
			Exports:          webExports,
			CryptoOperations: []CryptoOperation{{Function: "web/lib/application.<anonymous>@473:17", FindingID: "f-1", RuleID: "rule.qs"}},
		},
	}
	res, err := StitchWithOptions(app, DependencyGraph{app: {web}}, fragments, StitchOptions{EntryRootedOnly: true})
	if err != nil {
		t.Fatalf("stitch: %v", err)
	}
	cg := res.ToCallgraphExport(app, ScanMeta{Ecosystem: "node"})
	if len(cg.FindingGraphs) != 1 {
		t.Fatalf("finding graphs = %d, want 1", len(cg.FindingGraphs))
	}
	return cg.FindingGraphs[0]
}

// A member call no export names (`web.(default()).get`) reads what the
// package writes into that value through a computed key, listed under
// `web.(default()).[*]`: the call reaches the written function exactly.
// It fell back to the functions named get (a getter that only throws) and
// read unreachable.
func TestStitch_NodeAnyMemberAnswersAnUnnamedMember(t *testing.T) {
	t.Parallel()
	fg := nodeAnyMemberFinding(t, map[string]string{
		"web.default":         "web/lib/web.createApplication",
		"web.(default()).[*]": "web/lib/application.<anonymous>@473:17",
	})
	if fg.Reachability != ReachabilityReachable {
		t.Fatalf("got %q %q, want reachable", fg.Reachability, fg.UnresolvedReason)
	}
}

// A member the exports name keeps its own function: the computed write is a
// fallback, not a second target of every member.
func TestStitch_NodeAnyMemberYieldsToANamedExport(t *testing.T) {
	t.Parallel()
	fg := nodeAnyMemberFinding(t, map[string]string{
		"web.default":         "web/lib/web.createApplication",
		"web.(default()).get": "web/lib/application.get",
		"web.(default()).[*]": "web/lib/application.<anonymous>@473:17",
	})
	if fg.Reachability != ReachabilityUnreachable {
		t.Fatalf("got %q %q, want unreachable", fg.Reachability, fg.UnresolvedReason)
	}
}
