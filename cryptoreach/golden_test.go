// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cryptoreach

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"testing"

	gf "github.com/scanoss/reach/graphfrag"

	"github.com/scanoss/reach/cryptoreach/conditioned"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/golden")

// TestNewPlanRejectionsGolden pins every rejection envelope.
func TestNewPlanRejectionsGolden(t *testing.T) {
	sites := recordedCallSites(t)
	dep := Dependency{Purl: "pkg:maven/g/a", Version: "1", Direct: true}
	reqs := []Request{
		{SchemaVersion: "2", Dependencies: []Dependency{dep}, CallSites: sites},
		{SchemaVersion: "1", CallSites: sites},
		{SchemaVersion: "1", Dependencies: []Dependency{{Purl: "pkg:maven/a", Version: "1", Direct: true}}, CallSites: sites},
		{SchemaVersion: "1", Dependencies: []Dependency{{Purl: "pkg:maven/g/a", Direct: true}}, CallSites: sites},
		{SchemaVersion: "1", Dependencies: []Dependency{dep, {Purl: "pkg:maven/g/a@2"}}, CallSites: sites},
		{SchemaVersion: "1", Dependencies: []Dependency{{Purl: "pkg:pypi/a", Version: "1.0"}, {Purl: "pkg:pypi/A", Version: "1.0.0", Direct: true}, {Purl: "pkg:pypi/a", Version: "1.1"}}, CallSites: sites},
		{SchemaVersion: "1", Dependencies: []Dependency{{Purl: "pkg:maven/g/a", Version: "1"}}, CallSites: sites},
		{SchemaVersion: "1", Dependencies: []Dependency{dep}},
		{SchemaVersion: "1", Dependencies: []Dependency{dep}, CallSites: &gf.GraphFragmentExport{SchemaVersion: "graph-fragment-99.0"}},
		{SchemaVersion: "1", Dependencies: []Dependency{dep}, CallSites: sites, MaxChainsPerFinding: MaxChainsHigh + 1},
		{SchemaVersion: "1", Dependencies: []Dependency{dep}, CallSites: sites, MaxChainsPerFinding: -1},
		{SchemaVersion: "1", Dependencies: []Dependency{dep}, CallSites: sites, ConditionedRules: []conditioned.Rule{{ID: "bad", Metadata: map[string]string{"parameterCondition": "param[0]=="}}}},
	}
	out := make([]*Response, 0, len(reqs)+2)
	for _, req := range reqs {
		_, rejected := NewPlan(req, DefaultLimits)
		out = append(out, rejected)
	}
	_, rejected := NewPlan(Request{SchemaVersion: "1", Dependencies: []Dependency{dep, {Purl: "pkg:maven/g/b", Version: "1"}}, CallSites: sites}, Limits{MaxDependencies: 1, MaxCallSites: 1})
	out = append(out, rejected)
	_, rejected = NewPlan(Request{SchemaVersion: "1", Dependencies: []Dependency{dep}, CallSites: sites}, Limits{MaxDependencies: 1, MaxCallSites: 1})
	out = append(out, rejected)
	got, err := json.MarshalIndent(out, "", " ")
	if err != nil {
		t.Fatal(err)
	}
	checkGolden(t, "rejections", got)
}

func checkGolden(t *testing.T, name string, got []byte) {
	t.Helper()
	path := filepath.Join("testdata", "golden", name+".json.gz")
	if *updateGolden {
		var buf bytes.Buffer
		zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if _, err := zw.Write(got); err != nil {
			t.Fatal(err)
		}
		if err := zw.Close(); err != nil {
			t.Fatal(err)
		}
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	want := readGzipFixture(t, filepath.Join("golden", name+".json.gz"))
	if !bytes.Equal(got, want) {
		t.Fatalf("%s: response differs from testdata/golden/%s.json.gz (run with -update-golden only for an intended change)", name, name)
	}
}
