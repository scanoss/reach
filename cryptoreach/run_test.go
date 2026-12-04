// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cryptoreach

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	gf "github.com/scanoss/reach/graphfrag"
)

func readGzipFixture(t *testing.T, name string) []byte {
	t.Helper()
	f, err := os.Open(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	zr, err := gzip.NewReader(f)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The call sites are those client-encryption-java 1.8.7 makes into its
// dependencies, as the miner recorded them: structure only, no findings.
func recordedCallSites(t *testing.T) *gf.GraphFragmentExport {
	t.Helper()
	var doc gf.GraphFragmentExport
	if err := json.Unmarshal(readGzipFixture(t, "client-encryption.call-sites.json.gz"), &doc); err != nil {
		t.Fatal(err)
	}
	return &doc
}

// A canceled context fails the run at the stitch, with the context's error.
func TestRunCancelled(t *testing.T) {
	key := ComponentKey{Purl: "pkg:maven/g/a", Version: "1"}
	plan, rejected := NewPlan(Request{
		SchemaVersion: RequestSchemaVersion,
		Dependencies:  []Dependency{{Purl: key.Purl, Version: key.Version, Direct: true}},
		CallSites:     recordedCallSites(t),
	}, DefaultLimits)
	if rejected != nil {
		t.Fatalf("rejected: %s", rejected.InfoMessage)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, _, err := plan.Run(ctx, map[ComponentKey]Component{key: {Fragment: &Fragment{Module: "g:a"}}}, nil, RunOptions{})
	var runErr *RunError
	if !errors.As(err, &runErr) || runErr.Stage != "stitch" || !errors.Is(err, context.Canceled) {
		t.Fatalf("err %v, want a stitch RunError wrapping context.Canceled", err)
	}
}

func TestNewPlanRejects(t *testing.T) {
	sites := &gf.GraphFragmentExport{SchemaVersion: SchemaVersion}
	dep := Dependency{Purl: "pkg:maven/g/a", Version: "1", Direct: true}
	cases := map[string]struct {
		req  Request
		code InfoCode
		msg  string
	}{
		"schema":       {Request{SchemaVersion: "2", Dependencies: []Dependency{dep}, CallSites: sites}, InfoInvalidRequest, "schema_version"},
		"empty":        {Request{SchemaVersion: "1", CallSites: sites}, InfoInvalidRequest, "must not be empty"},
		"bad purl":     {Request{SchemaVersion: "1", Dependencies: []Dependency{{Purl: "pkg:maven/a", Version: "1", Direct: true}}, CallSites: sites}, InfoInvalidRequest, "invalid purl"},
		"no version":   {Request{SchemaVersion: "1", Dependencies: []Dependency{{Purl: "pkg:maven/g/a", Direct: true}}, CallSites: sites}, InfoInvalidRequest, "version is required"},
		"conflict":     {Request{SchemaVersion: "1", Dependencies: []Dependency{dep, {Purl: "pkg:maven/g/a@2"}}, CallSites: sites}, InfoInvalidRequest, "conflicting versions"},
		"no direct":    {Request{SchemaVersion: "1", Dependencies: []Dependency{{Purl: "pkg:maven/g/a", Version: "1"}}, CallSites: sites}, InfoInvalidRequest, "at least one must be direct"},
		"no sites":     {Request{SchemaVersion: "1", Dependencies: []Dependency{dep}}, InfoInvalidRequest, "call_sites: required"},
		"sites schema": {Request{SchemaVersion: "1", Dependencies: []Dependency{dep}, CallSites: &gf.GraphFragmentExport{SchemaVersion: "graph-fragment-99.0"}}, InfoUnsupportedSchema, "call_sites"},
		"chains":       {Request{SchemaVersion: "1", Dependencies: []Dependency{dep}, CallSites: sites, MaxChainsPerFinding: MaxChainsHigh + 1}, InfoInvalidRequest, "max_chains_per_finding"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			plan, rejected := NewPlan(c.req, DefaultLimits)
			if plan != nil || rejected == nil || rejected.InfoCode != c.code || !strings.Contains(rejected.InfoMessage, c.msg) {
				t.Fatalf("plan %v rejected %+v, want %s containing %q", plan, rejected, c.code, c.msg)
			}
		})
	}
	tooMany := Request{SchemaVersion: "1", Dependencies: []Dependency{dep, {Purl: "pkg:maven/g/b", Version: "1"}}, CallSites: sites}
	if _, rejected := NewPlan(tooMany, Limits{MaxDependencies: 1, MaxCallSites: 1}); rejected == nil || !strings.Contains(rejected.InfoMessage, "at most 1") {
		t.Fatalf("over the dependency limit: %+v", rejected)
	}
}

// The request's requires edges win; without them the caller's recorded edges
// are kept only between pinned components, whatever version they name.
func TestPlanEdges(t *testing.T) {
	a, b, c := ComponentKey{Purl: "pkg:maven/g/a", Version: "1"}, ComponentKey{Purl: "pkg:maven/g/b", Version: "2"}, ComponentKey{Purl: "pkg:maven/g/c", Version: "3"}
	req := Request{SchemaVersion: "1", CallSites: &gf.GraphFragmentExport{SchemaVersion: SchemaVersion}, Dependencies: []Dependency{
		{Purl: a.Purl, Version: a.Version, Direct: true, Requires: []string{b.Purl, "pkg:maven/g/unpinned", a.Purl}},
		{Purl: b.Purl, Version: b.Version},
		{Purl: c.Purl, Version: c.Version},
	}}
	plan, rejected := NewPlan(req, DefaultLimits)
	if rejected != nil {
		t.Fatal(rejected.InfoMessage)
	}
	edges, fromRequest := plan.RequestEdges()
	if !fromRequest || !reflect.DeepEqual(edges, map[ComponentKey][]ComponentKey{a: {b}}) {
		t.Errorf("request edges %v (%v), want a -> b", edges, fromRequest)
	}
	got := plan.EdgesFrom(map[ComponentKey][]string{b: {"pkg:maven/g/c@9", "pkg:maven/g/x", b.Purl}})
	if !reflect.DeepEqual(got, map[ComponentKey][]ComponentKey{b: {c}}) {
		t.Errorf("recorded edges %v, want b -> c", got)
	}
	req.Dependencies[0].Requires = nil
	plan, _ = NewPlan(req, DefaultLimits)
	if _, fromRequest := plan.RequestEdges(); fromRequest {
		t.Error("no requires: edges must come from the caller")
	}
}
