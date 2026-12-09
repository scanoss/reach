// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

// nodeReexportFinding stitches app -> web -> parser, where web re-exports
// parser's `form` (express's `exports.urlencoded = bodyParser.urlencoded`)
// and the application calls web.form. webExports is what web's fragment
// lists; parser lists parser.form as its function form, which holds the
// finding.
func nodeReexportFinding(t *testing.T, webExports map[string]string) ExportFindingGraph {
	t.Helper()
	app := ComponentKey{Purl: "pkg:npm/app", Version: "1.0.0"}
	web := ComponentKey{Purl: "pkg:npm/web", Version: "4.17.1"}
	parser := ComponentKey{Purl: "pkg:npm/parser", Version: "1.19.0"}
	fragments := map[ComponentKey]Fragment{
		app: {
			Component: app, GraphAlgoVersion: GraphAlgoVersionNode,
			Functions:     []Function{{Signature: "app/index.<module>"}},
			ExternalCalls: []ExternalCall{{Caller: "app/index.<module>", TargetSignature: "web.form", Resolution: ResolutionExact, MethodName: "form", CallSite: 6}},
			EntryKinds:    map[string]string{"app/index.<module>": RootKindMain},
		},
		web: {
			Component: web, Module: "web", GraphAlgoVersion: GraphAlgoVersionNode,
			Functions: []Function{{Signature: "web/lib/web.<module>"}},
			Exports:   webExports,
		},
		parser: {
			Component: parser, Module: "parser", GraphAlgoVersion: GraphAlgoVersionNode,
			Functions:        []Function{{Signature: "parser/lib/types/form.form"}},
			Exports:          map[string]string{"parser.form": "parser/lib/types/form.form"},
			CryptoOperations: []CryptoOperation{{Function: "parser/lib/types/form.form", FindingID: "f-1", RuleID: "rule.qs"}},
		},
	}
	res, err := StitchWithOptions(app, DependencyGraph{app: {web}, web: {parser}}, fragments, StitchOptions{EntryRootedOnly: true})
	if err != nil {
		t.Fatalf("stitch: %v", err)
	}
	cg := res.ToCallgraphExport(app, ScanMeta{Ecosystem: "node"})
	if len(cg.FindingGraphs) != 1 {
		t.Fatalf("finding graphs = %d, want 1", len(cg.FindingGraphs))
	}
	return cg.FindingGraphs[0]
}

// A Node package's export may name another package's public path: web lists
// web.form as parser.form, which parser's exports resolve, so the
// application's web.form() reaches parser's function.
func TestStitch_NodeExportNamesAnotherPackage(t *testing.T) {
	t.Parallel()
	fg := nodeReexportFinding(t, map[string]string{"web.form": "parser.form"})
	if fg.Reachability != ReachabilityReachable {
		t.Fatalf("got %q %q, want reachable", fg.Reachability, fg.UnresolvedReason)
	}
}

// A graph that does not list the re-export (one stored before
// graph-algo-node-18) leaves web.form unresolved. web declares no function
// form, parser does: the call may run it, so the finding reads unknown
// (unresolved_dispatch). It read unreachable, which claims every route was in
// the graph.
func TestStitch_NodeUnresolvedCallLooksBehindTheDependency(t *testing.T) {
	t.Parallel()
	fg := nodeReexportFinding(t, nil)
	if fg.Reachability != ReachabilityUnknown || fg.UnresolvedReason != UnresolvedReasonDispatch {
		t.Fatalf("got %q %q, want %q %q", fg.Reachability, fg.UnresolvedReason, ReachabilityUnknown, UnresolvedReasonDispatch)
	}
}
