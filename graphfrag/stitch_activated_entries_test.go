// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"testing"
)

// activatedFixture is an application whose main calls the framework's run, and
// a framework whose request filter (filter#3) nothing in the graph calls: the
// framework's runtime does, once run has started it. The filter reaches the
// annotated sink. The application also has an unrelated helper that reaches
// a second sink directly.
func activatedFixture() (ComponentKey, DependencyGraph, map[ComponentKey]Fragment) {
	app := ComponentKey{Purl: "pkg:maven/com.acme/app", Version: "1.0.0"}
	fw := ComponentKey{Purl: "pkg:maven/org.fw/fw-core", Version: "2.0.0"}
	server := ComponentKey{Purl: "pkg:maven/org.server/server-core", Version: "9.0.0"}
	fragments := map[ComponentKey]Fragment{
		app: {
			Component: app,
			Module:    "com.acme:app",
			Functions: []Function{
				{Signature: "com.acme.(App).main#1", FilePath: "App.java"},
				{Signature: "com.acme.(App).helper#0", FilePath: "App.java"},
			},
			EntryKinds: map[string]string{"com.acme.(App).main#1": RootKindMain},
			InternalEdges: []InternalEdge{
				{Caller: "com.acme.(App).main#1", Callee: "com.acme.(App).helper#0", Resolution: ResolutionExact},
			},
			ExternalCalls: []ExternalCall{
				{Caller: "com.acme.(App).main#1", TargetSignature: "org.fw.(Framework).run#2", Resolution: ResolutionExact},
				{Caller: "com.acme.(App).helper#0", TargetSignature: "org.fw.(Tags).method#1", Resolution: ResolutionExact},
			},
		},
		fw: {
			Component: fw,
			Module:    "org.fw:fw-core",
			Functions: []Function{
				{Signature: "org.fw.(Framework).run#2", FilePath: "Framework.java"},
				{Signature: "org.fw.(MetricsFilter).filter#3", FilePath: "MetricsFilter.java"},
				{Signature: "org.fw.(Tags).method#1", FilePath: "Tags.java"},
				{Signature: "org.fw.(Tags).uri#1", FilePath: "Tags.java"},
			},
			EntryKinds: map[string]string{"org.fw.(MetricsFilter).filter#3": RootKindFrameworkEntry},
			InternalEdges: []InternalEdge{
				{Caller: "org.fw.(MetricsFilter).filter#3", Callee: "org.fw.(Tags).method#1", Resolution: ResolutionExact},
				{Caller: "org.fw.(MetricsFilter).filter#3", Callee: "org.fw.(Tags).uri#1", Resolution: ResolutionExact},
			},
			CryptoOperations: []CryptoOperation{
				{Function: "org.fw.(Tags).method#1", FindingID: "f-method", RuleID: "r", Symbol: "Tags.method"},
				{Function: "org.fw.(Tags).uri#1", FindingID: "f-uri", RuleID: "r", Symbol: "Tags.uri"},
			},
		},
		server: {
			Component: server,
			Module:    "org.server:server-core",
			Functions: []Function{{Signature: "org.server.(Server).start#0", FilePath: "Server.java"}},
		},
	}
	deps := DependencyGraph{app: {fw, server}}
	return app, deps, fragments
}

var activatedFilterRule = ActivatedEntry{
	Functions:   []string{"org.fw.(MetricsFilter).filter#*"},
	WhenCalled:  []string{"org.fw.(Framework).run#*"},
	WhenPresent: []string{"pkg:maven/org.server/server-core"},
}

func stitchedChains(t *testing.T, res *Result, findingID string) [][]string {
	t.Helper()
	var out [][]string
	for _, c := range res.Chains {
		if c.FindingID != findingID || c.IndexOnly || len(c.Frames) < 2 {
			continue
		}
		var sigs []string
		for _, f := range c.Frames {
			sigs = append(sigs, f.Signature)
		}
		out = append(out, sigs)
	}
	return out
}

// A function of a dependency that the framework calls is an entry once the
// application starts the framework: the sink only the filter reaches gets a
// chain rooted at the filter, as a framework entry.
func TestStitchActivatedEntry_RootsDependencyEntry(t *testing.T) {
	t.Parallel()
	root, deps, fragments := activatedFixture()

	before, err := StitchWithOptions(root, deps, fragments, StitchOptions{EntryRootedOnly: true})
	if err != nil {
		t.Fatal(err)
	}
	if got := stitchedChains(t, before, "f-uri"); len(got) != 0 {
		t.Fatalf("without activated entries the filter is no root, got chains %v", got)
	}

	res, err := StitchWithOptions(root, deps, fragments, StitchOptions{EntryRootedOnly: true, ActivatedEntries: []ActivatedEntry{activatedFilterRule}})
	if err != nil {
		t.Fatal(err)
	}
	got := stitchedChains(t, res, "f-uri")
	if len(got) != 1 || got[0][0] != "org.fw.(MetricsFilter).filter#3" || got[0][1] != "org.fw.(Tags).uri#1" {
		t.Fatalf("chains to f-uri = %v, want one rooted at the filter", got)
	}
	for _, c := range res.Chains {
		if c.FindingID == "f-uri" && len(c.Frames) > 1 {
			if kind := res.RootKind(c); kind != RootKindFrameworkEntry {
				t.Fatalf("root kind = %q, want %q", kind, RootKindFrameworkEntry)
			}
		}
	}
}

// A sink the application reaches itself keeps the application's chain: the
// dependency's entries are only tried when no application root reaches it.
func TestStitchActivatedEntry_ApplicationChainFirst(t *testing.T) {
	t.Parallel()
	root, deps, fragments := activatedFixture()
	res, err := StitchWithOptions(root, deps, fragments, StitchOptions{EntryRootedOnly: true, ActivatedEntries: []ActivatedEntry{activatedFilterRule}})
	if err != nil {
		t.Fatal(err)
	}
	for _, chain := range stitchedChains(t, res, "f-method") {
		if chain[0] != "com.acme.(App).main#1" {
			t.Fatalf("chain to f-method starts at %q, want the application's main: %v", chain[0], chain)
		}
	}
	if len(stitchedChains(t, res, "f-method")) == 0 {
		t.Fatal("f-method lost its application chain")
	}
}

// An entry stays dead while its activation does not hold: the application
// does not call the framework's run, or a component the rule needs is not in
// the closure.
func TestStitchActivatedEntry_NeedsActivation(t *testing.T) {
	t.Parallel()
	notCalled := activatedFilterRule
	notCalled.WhenCalled = []string{"org.fw.(Framework).stop#*"}
	absent := activatedFilterRule
	absent.WhenPresent = []string{"pkg:maven/org.other/other-server"}
	for name, rule := range map[string]ActivatedEntry{"not called": notCalled, "component absent": absent} {
		root, deps, fragments := activatedFixture()
		res, err := StitchWithOptions(root, deps, fragments, StitchOptions{EntryRootedOnly: true, ActivatedEntries: []ActivatedEntry{rule}})
		if err != nil {
			t.Fatal(err)
		}
		if got := stitchedChains(t, res, "f-uri"); len(got) != 0 {
			t.Fatalf("%s: the filter must stay dead, got chains %v", name, got)
		}
	}
}

func TestMatchFunctionPattern(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		pattern, key string
		want         bool
	}{
		{"org.fw.(Framework).run#*", "org.fw.(Framework).run#2$Class,String[]", true},
		{"org.fw.(Framework).run#*", "org.fw.(Framework).runner#0", false},
		{"org.fw.(Framework).run#2$Class,String[]", "org.fw.(Framework).run#2$Class,String[]", true},
		{"*.(UrlDispatcher).add_static", "aiohttp.web_urldispatcher.(UrlDispatcher).add_static", true},
		{"*.(UrlDispatcher).add_static", "aiohttp.web_urldispatcher.(UrlDispatcher).add_static_x", false},
	} {
		if got := matchFunctionPattern(tc.pattern, tc.key); got != tc.want {
			t.Errorf("matchFunctionPattern(%q, %q) = %v, want %v", tc.pattern, tc.key, got, tc.want)
		}
	}
}

// An activated entry can activate another rule: the handler a route installs
// creates the response the server prepares.
func TestStitchActivatedEntry_ChainsActivation(t *testing.T) {
	t.Parallel()
	root, deps, fragments := activatedFixture()
	fw := deps[root][0]
	f := fragments[fw]
	f.Functions = append(f.Functions, Function{Signature: "org.fw.(Response).prepare#1", FilePath: "Response.java"}, Function{Signature: "org.fw.(Response).<init>#0", FilePath: "Response.java"})
	// The filter no longer reaches uri itself; the response it creates does,
	// once the server prepares it.
	f.InternalEdges = []InternalEdge{
		{Caller: "org.fw.(MetricsFilter).filter#3", Callee: "org.fw.(Tags).method#1", Resolution: ResolutionExact},
		{Caller: "org.fw.(MetricsFilter).filter#3", Callee: "org.fw.(Response).<init>#0", Resolution: ResolutionExact},
		{Caller: "org.fw.(Response).prepare#1", Callee: "org.fw.(Tags).uri#1", Resolution: ResolutionExact},
	}
	fragments[fw] = f
	prepare := ActivatedEntry{Functions: []string{"org.fw.(Response).prepare#*"}, WhenCalled: []string{"org.fw.(Response).<init>#*"}}
	res, err := StitchWithOptions(root, deps, fragments, StitchOptions{EntryRootedOnly: true, ActivatedEntries: []ActivatedEntry{prepare, activatedFilterRule}})
	if err != nil {
		t.Fatal(err)
	}
	got := stitchedChains(t, res, "f-uri")
	if len(got) != 1 || got[0][0] != "org.fw.(Response).prepare#1" {
		t.Fatalf("chains to f-uri = %v, want one rooted at the prepare the filter activates", got)
	}
}
