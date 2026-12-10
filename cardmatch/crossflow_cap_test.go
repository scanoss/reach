// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// A cross-file trace the hop cap cuts before the source is one truncated
// finding at the sink, never dropped; one within the cap is a complete flow,
// and one that ends at no source without a cap reports nothing, nor does a
// cut no source can be reached from (deep_no_source). A second
// source (other) leaves the truncated sink one finding, and a sink it
// reaches (mixed) is not also reported truncated for the cut source. A
// trace cut twice is reported when any cut reaches a source (two_cuts). Only a
// complete flow records its source.
func TestCrossFlowCapTruncates(t *testing.T) {
	for _, c := range []struct {
		lang                       string
		flow                       testFlow
		sinks, eight, nine, twoCut string
	}{
		{"python", testFlow{from: "{call: acme.client.make}", to: "{call: [acme.shell.run]}"}, "sinks.py", "eight_hops", "nine_hops", "two_cuts"},
		{"javascript", testFlow{from: "{call: [client.make]}", to: "{call: [shell.run]}"}, "sinks.js", "eightHops", "nineHops", "twoCuts"},
	} {
		t.Run(c.lang, func(t *testing.T) {
			got := map[string]string{}
			for _, f := range flowFixture(t, "crossflow_cap", c.lang, c.flow) {
				if f.File != c.sinks {
					t.Errorf("finding at %s:%d, want the sink file", f.File, f.Line)
				}
				if f.FlowTruncated != (f.Source == nil) {
					t.Errorf("%s:%d: truncated=%v with source %v, want a source on complete flows only", f.File, f.Line, f.FlowTruncated, f.Source)
				}
				first, last := f.Flow[0], f.Flow[len(f.Flow)-1]
				if last.Kind != "sink" || last.File != f.File || last.Line != f.Line {
					t.Errorf("%s:%d: flow ends at %v, want the sink", f.File, f.Line, last)
				}
				fn := strings.TrimPrefix(last.Caller, "sinks.")
				if _, dup := got[fn]; dup {
					t.Errorf("%s: two findings", fn)
				}
				got[fn] = fmt.Sprintf("truncated=%v first=%s steps=%d in=%s", f.FlowTruncated, first.Kind, len(f.Flow), strings.TrimSuffix(first.File, filepath.Ext(first.File)))
			}
			want := map[string]string{
				c.eight: "truncated=false first=source steps=10 in=chain",
				c.nine:  "truncated=true first=truncated steps=11 in=chain",
				// Two cuts: the first (deep) reaches no source, the second (chain) does.
				c.twoCut: "truncated=true first=truncated steps=12 in=chain",
				"mixed":  "truncated=false first=source steps=3 in=other",
			}
			if fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("got %v\nwant %v", got, want)
			}
		})
	}
}

// Once the node budget is spent the walk cuts at the next node, at any hop.
func TestCrossFlowNodeCap(t *testing.T) {
	at := &Site{File: "app.py", Line: 3, Caller: "app.f"}
	x := &crossFlow{visited: crossFlowMaxNodes}
	got := x.value(&SourceNode{Type: "VARIABLE", Name: "v"}, "app.f", at, 0, "")
	if len(got) != 1 || len(got[0]) != 1 || got[0][0] != (FlowStep{File: "app.py", Line: 3, Kind: "truncated", Caller: "app.f"}) {
		t.Errorf("flows %v, want one cut at app.py:3", got)
	}
}
