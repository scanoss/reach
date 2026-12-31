// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"
)

// goFragment mines one Go module and reads it back from the compact form a
// store holds.
func goFragment(t *testing.T, key graphfrag.ComponentKey, module string, files map[string]string, edit func(*graphfrag.GraphFragmentExport)) graphfrag.Fragment {
	t.Helper()
	dir := t.TempDir()
	writeTempFiles(t, dir, files)
	graph, err := callgraph.NewBuilderForEcosystem("go", callgraph.NewGoParser()).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{Graph: graph, Ecosystem: EcosystemGo, RootModule: module, ProjectRoot: dir}
	var buf bytes.Buffer
	if err := WriteCompact(&buf, in); err != nil {
		t.Fatal(err)
	}
	var doc graphfrag.GraphFragmentExport
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if want := Build(in); !reflect.DeepEqual(doc.GoGuards, want.GoGuards) || !doc.ScanMetadata.GoGuards || !want.ScanMetadata.GoGuards {
		t.Fatalf("go_guards differ between the two writers:\n got %+v\nwant %+v", doc.GoGuards, want.GoGuards)
	}
	if edit != nil {
		edit(&doc)
	}
	return doc.ToFragment(key)
}

// An application reaches crypto two modules down; every step names the
// conditions its call runs under, in the module that writes them.
func TestStitchedChainCarriesConditions(t *testing.T) {
	app := graphfrag.ComponentKey{Purl: "pkg:golang/example.com/app", Version: "1.0.0"}
	mid := graphfrag.ComponentKey{Purl: "pkg:golang/example.com/mid", Version: "1.0.0"}
	low := graphfrag.ComponentKey{Purl: "pkg:golang/example.com/low", Version: "1.0.0"}
	appFiles := map[string]string{"main.go": `package main

import "example.com/mid"

func main() {
	mid.Serve(mid.Config{})
}
`}
	midFiles := map[string]string{"mid.go": `package mid

import "example.com/low"

type Config struct{ UsePeerCAWhitelist, Off bool }

func Serve(c Config) {
	if c.Off {
		return
	}
	if c.UsePeerCAWhitelist {
		low.Sum(1)
	}
}
`}
	lowFiles := map[string]string{"low.go": `package low

import "crypto/md5"

func Sum(kind int) {
	switch kind {
	case 1:
		md5.New()
	}
}
`}
	stitch := func(edit func(*graphfrag.GraphFragmentExport)) []graphfrag.ExportChainNode {
		t.Helper()
		frags := map[graphfrag.ComponentKey]graphfrag.Fragment{
			app: goFragment(t, app, "example.com/app", appFiles, nil),
			mid: goFragment(t, mid, "example.com/mid", midFiles, edit),
			low: goFragment(t, low, "example.com/low", lowFiles, nil),
		}
		lowFrag := frags[low]
		lowFrag.CryptoOperations = []graphfrag.CryptoOperation{{
			Function: "example.com/low.Sum", FindingID: "f-1", RuleID: "test.md5", FilePath: "low.go", StartLine: 8,
		}}
		frags[low] = lowFrag
		res, err := graphfrag.StitchWithOptions(app, graphfrag.DependencyGraph{app: {mid}, mid: {low}}, frags, graphfrag.StitchOptions{EntryRootedOnly: true})
		if err != nil {
			t.Fatal(err)
		}
		cg := res.ToCallgraphExport(app, graphfrag.ScanMeta{Ecosystem: EcosystemGo, InternedFrames: true})
		if len(cg.FindingGraphs) != 1 || len(cg.FindingGraphs[0].CallChains) != 1 || cg.FindingGraphs[0].Reachability != graphfrag.ReachabilityReachable {
			t.Fatalf("want one reachable finding with one chain: %+v", cg.FindingGraphs)
		}
		return cg.FindingGraphs[0].CallChains[0]
	}

	chain := stitch(nil)
	want := [][]graphfrag.ExportCondition{
		{},
		{
			{Kind: "after_exit", Expression: "c.Off", Negated: true, Line: 8},
			{Kind: "if", Expression: "c.UsePeerCAWhitelist", Line: 11},
		},
		{{Kind: "case", Expression: "1", Subject: "kind", Line: 7}},
	}
	if len(chain) != len(want) {
		t.Fatalf("chain has %d frames, want %d", len(chain), len(want))
	}
	for i := range want {
		if !reflect.DeepEqual(chain[i].Conditions, want[i]) {
			t.Errorf("frame %d conditions = %+v, want %+v", i, chain[i].Conditions, want[i])
		}
	}
	raw, err := json.Marshal(chain[0])
	if err != nil || !strings.Contains(string(raw), `"conditions":[]`) {
		t.Errorf("a frame with no condition must say so: %s, %v", raw, err)
	}

	// A graph mined before the conditions keeps its route and claims nothing.
	chain = stitch(func(doc *graphfrag.GraphFragmentExport) {
		doc.GoGuards, doc.ScanMetadata.GoGuards = nil, false
	})
	if len(chain) != 3 || chain[1].Conditions != nil || chain[2].Conditions == nil {
		t.Errorf("mixed closure: conditions = %+v / %+v", chain[1].Conditions, chain[2].Conditions)
	}
	if raw, err = json.Marshal(chain[1]); err != nil || strings.Contains(string(raw), "conditions") {
		t.Errorf("an old graph must not claim the source has no condition: %s, %v", raw, err)
	}
}
