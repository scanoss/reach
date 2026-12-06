// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"testing"

	gf "github.com/scanoss/reach/graphfrag"
)

// An advisory the application reaches only from dead code (functions the
// producer judged dead_if_uncalled, and what only they call) is unknown
// (only_from_uncalled_code), not reachable; the chains stay for triage.
// Liveness is graphfrag.LiveFunctions, shared with the crypto export: an
// uncalled function the producer did not judge dead (a callback, a decorated
// handler) may run, and without recognized entry points (a library) or
// without the dead-code judgement nothing is uncalled.
func TestOnlyFromUncalledCode(t *testing.T) {
	const live, dead = "app.main.main", "app.main.never_called"
	deadLoad := appCall{caller: dead, target: fnLoad, line: 20, args: []gf.Parameter{opaque(0, "f")}}
	liveDump := appCall{caller: live, target: fnDump, line: 5, args: []gf.Parameter{opaque(0, "d")}}
	liveLoad := appCall{caller: live, target: fnLoad, line: 6, args: []gf.Parameter{opaque(0, "f")}}
	sites := func(entries bool, calls ...appCall) *gf.GraphFragmentExport {
		doc := appSites(calls...)
		doc.ScanMetadata.EntryKinds = true
		doc.ScanMetadata.DeadIfUncalled = true
		for i := range doc.Functions {
			if entries && doc.Functions[i].Key == live {
				doc.Functions[i].EntryKind = gf.RootKindMain
			}
			if doc.Functions[i].Key == dead {
				doc.Functions[i].DeadIfUncalled = true
			}
		}
		return doc
	}
	cases := []struct {
		name   string
		doc    func() *gf.GraphFragmentExport
		want   Verdict
		reason string
	}{
		{"only from a function main never calls", func() *gf.GraphFragmentExport { return sites(true, liveDump, deadLoad) }, Unknown, ReasonOnlyFromUncalledCode},
		{"main calls it", func() *gf.GraphFragmentExport {
			doc := sites(true, liveDump, deadLoad)
			doc.InternalEdges = append(doc.InternalEdges, gf.GraphFragmentEdge{CallerKey: live, CalleeKey: dead, Resolution: string(gf.ResolutionExact)})
			return doc
		}, Reachable, ""},
		{"also from main", func() *gf.GraphFragmentExport { return sites(true, liveLoad, deadLoad) }, Reachable, ""},
		{"no entry point recognized", func() *gf.GraphFragmentExport { return sites(false, liveDump, deadLoad) }, Reachable, ""},
		{"no entry kinds recorded", func() *gf.GraphFragmentExport {
			doc := sites(true, liveDump, deadLoad)
			doc.ScanMetadata.EntryKinds = false
			return doc
		}, Reachable, ""},
		{"no dead-code judgement recorded", func() *gf.GraphFragmentExport {
			doc := sites(true, liveDump, deadLoad)
			doc.ScanMetadata.DeadIfUncalled = false
			return doc
		}, Reachable, ""},
		{"uncalled but not judged dead (a callback, a decorated handler)", func() *gf.GraphFragmentExport {
			doc := sites(true, liveDump, deadLoad)
			for i := range doc.Functions {
				doc.Functions[i].DeadIfUncalled = false
			}
			return doc
		}, Reachable, ""},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			in := yamlInput([]*Card{yamlCard(nil)})
			in.CallSites = tt.doc()
			v := only(t, mustAnalyze(t, in))
			if v.Verdict != tt.want || v.Reason != tt.reason {
				t.Fatalf("verdict = %s/%s, want %s/%s", v.Verdict, v.Reason, tt.want, tt.reason)
			}
			if len(v.CallChains) == 0 {
				t.Error("the chains must be kept")
			}
		})
	}
}
