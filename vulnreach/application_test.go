// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

func appRequest(calls ...appCall) Request {
	return Request{
		SchemaVersion:     RequestSchemaVersion,
		Dependencies:      []appreach.Dependency{{Purl: yamlKey.Purl, Version: yamlKey.Version, Direct: true}},
		CallSites:         appSites(calls...),
		IncludeCallChains: true,
	}
}

func unsafeCall() appCall {
	return loadCall(opaque(0, "f"), keyword(1, "Loader", "yaml.UnsafeLoader"))
}

func TestNewPlanRejections(t *testing.T) {
	many := appRequest()
	for i := 0; i < 3; i++ {
		many.CallSites.ExternalCalls = append(many.CallSites.ExternalCalls, gf.GraphFragmentExternal{})
	}
	cases := []struct {
		name   string
		mutate func(*Request)
		limits appreach.Limits
		want   InfoCode
	}{
		{"bad schema version", func(r *Request) { r.SchemaVersion = "2" }, appreach.Limits{}, InfoInvalidRequest},
		{"no dependencies", func(r *Request) { r.Dependencies = nil }, appreach.Limits{}, InfoInvalidRequest},
		{"no call_sites", func(r *Request) { r.CallSites = nil }, appreach.Limits{}, InfoInvalidRequest},
		{"unsupported graph schema", func(r *Request) { r.CallSites.SchemaVersion = "graph-fragment-9.0" }, appreach.Limits{}, InfoUnsupportedSchema},
		{"too many call sites", func(r *Request) { r.CallSites = many.CallSites }, appreach.Limits{MaxDependencies: 10, MaxCallSites: 2}, InfoInvalidRequest},
		{"negative max chains", func(r *Request) { r.MaxChainsPerAdvisory = -1 }, appreach.Limits{}, InfoInvalidRequest},
		{"max chains too high", func(r *Request) { r.MaxChainsPerAdvisory = MaxChainsHigh + 1 }, appreach.Limits{}, InfoInvalidRequest},
		{"known advisories for unknown purl", func(r *Request) { r.KnownAdvisories = map[string][]string{"pkg:pypi/other": {"CVE-1"}} }, appreach.Limits{}, InfoInvalidRequest},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := appRequest(unsafeCall())
			tc.mutate(&req)
			plan, resp := NewPlan(req, tc.limits)
			if plan != nil || resp == nil {
				t.Fatalf("plan = %v, resp = %v", plan, resp)
			}
			if resp.InfoCode != tc.want || resp.InfoMessage == "" || resp.Status.Status != "SUCCESS" || resp.SchemaVersion != RequestSchemaVersion {
				t.Fatalf("resp = %+v", resp)
			}
		})
	}
}

func TestPlanRunReachable(t *testing.T) {
	plan, rej := NewPlan(appRequest(unsafeCall()), appreach.Limits{})
	if rej != nil {
		t.Fatal(rej)
	}
	if len(plan.Keys) != 1 || plan.Keys[0] != yamlKey {
		t.Fatalf("keys = %v", plan.Keys)
	}
	resp, err := plan.Run(context.Background(), map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version)}, nil, &CardSet{Cards: []*Card{yamlCard(unsafeLoaderCondition())}})
	if err != nil {
		t.Fatal(err)
	}
	if resp.InfoCode != InfoReady || resp.Status.Message != "Reachability computed" || resp.Summary[Reachable] != 1 {
		t.Fatalf("resp = %+v", resp)
	}
	d := resp.Dependencies[0]
	if d.InfoCode != InfoReady || !d.Direct || len(d.Advisories) != 1 || d.Advisories[0].Verdict != Reachable || len(d.Advisories[0].CallChains) == 0 {
		t.Fatalf("dep = %+v", d)
	}
}

func TestPlanRunOmitsChainsUnlessAsked(t *testing.T) {
	req := appRequest(unsafeCall())
	req.IncludeCallChains = false
	plan, _ := NewPlan(req, appreach.Limits{})
	resp, err := plan.Run(context.Background(), map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version)}, nil, &CardSet{Cards: []*Card{yamlCard(unsafeLoaderCondition())}})
	if err != nil {
		t.Fatal(err)
	}
	if a := resp.Dependencies[0].Advisories[0]; a.Verdict != Reachable || a.CallChains != nil {
		t.Fatalf("advisory = %+v", a)
	}
}

func TestPlanRunDependencyWithoutGraph(t *testing.T) {
	other := appreach.Dependency{Purl: "pkg:pypi/requests", Version: "2.0.0", Direct: true}
	req := appRequest(unsafeCall())
	req.Dependencies = append(req.Dependencies, other)
	plan, rej := NewPlan(req, appreach.Limits{})
	if rej != nil {
		t.Fatal(rej)
	}
	cards := &CardSet{Cards: []*Card{yamlCard(unsafeLoaderCondition())}}
	t.Run("one of two has a graph", func(t *testing.T) {
		resp, err := plan.Run(context.Background(), map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version)}, nil, cards)
		if err != nil {
			t.Fatal(err)
		}
		if resp.InfoCode != InfoReady || len(resp.Dependencies) != 2 {
			t.Fatalf("resp = %+v", resp)
		}
		if d := resp.Dependencies[1]; d.Purl != other.Purl || d.InfoCode != InfoNoInfo || d.InfoMessage == "" || d.Advisories == nil || len(d.Advisories) != 0 {
			t.Fatalf("dep = %+v", d)
		}
	})
	t.Run("graphless dep with a card is unknown", func(t *testing.T) {
		resp, err := plan.Run(context.Background(), map[ComponentKey]Fragment{}, nil, cards)
		if err != nil {
			t.Fatal(err)
		}
		d := resp.Dependencies[0]
		if d.InfoCode != InfoNoInfo || len(d.Advisories) != 1 || d.Advisories[0].Verdict != Unknown || d.Advisories[0].Reason != ReasonDependencyWithoutGraph {
			t.Fatalf("dep = %+v", d)
		}
		if resp.InfoCode != InfoNoInfo || resp.Status.Status != "SUCCESS" {
			t.Fatalf("envelope = %+v", resp)
		}
	})
}

func TestPlanRunKnownAdvisoriesWithoutCard(t *testing.T) {
	req := appRequest(unsafeCall())
	req.KnownAdvisories = map[string][]string{yamlKey.Purl + "@" + yamlKey.Version: {"CVE-2099-1"}}
	plan, rej := NewPlan(req, appreach.Limits{})
	if rej != nil {
		t.Fatal(rej)
	}
	resp, err := plan.Run(context.Background(), map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version)}, nil, &CardSet{})
	if err != nil {
		t.Fatal(err)
	}
	a := resp.Dependencies[0].Advisories
	if len(a) != 1 || a[0].Advisory != "CVE-2099-1" || a[0].Verdict != NotAnalyzed || a[0].Reason != ReasonNoCard {
		t.Fatalf("advisories = %+v", a)
	}
	if resp.Summary[NotAnalyzed] != 1 {
		t.Fatalf("summary = %v", resp.Summary)
	}
}

func TestPlanRunNotAffectedVersion(t *testing.T) {
	req := appRequest(unsafeCall())
	req.Dependencies[0].Version = "5.4"
	plan, rej := NewPlan(req, appreach.Limits{})
	if rej != nil {
		t.Fatal(rej)
	}
	key := ComponentKey{Purl: yamlKey.Purl, Version: "5.4"}
	resp, err := plan.Run(context.Background(), map[ComponentKey]Fragment{key: yamlFragment("5.4")}, nil, &CardSet{Cards: []*Card{yamlCard(nil)}})
	if err != nil {
		t.Fatal(err)
	}
	d := resp.Dependencies[0]
	if len(d.Advisories) != 0 || len(d.NotAffectedVersion) != 1 {
		t.Fatalf("dep = %+v", d)
	}
}

func TestRequestResponseJSON(t *testing.T) {
	req := appRequest(unsafeCall())
	req.MaxChainsPerAdvisory = 3
	req.KnownAdvisories = map[string][]string{yamlKey.Purl: {"CVE-1"}}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema_version", "dependencies", "call_sites", "include_call_chains", "max_chains_per_advisory", "known_advisories"} {
		if _, ok := fields[k]; !ok {
			t.Errorf("request lacks %q: %s", k, raw)
		}
	}
	var back Request
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back, req) {
		t.Fatalf("request round trip:\n got %+v\nwant %+v", back, req)
	}

	plan, _ := NewPlan(req, appreach.Limits{})
	resp, err := plan.Run(context.Background(), map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version)}, nil, &CardSet{Cards: []*Card{yamlCard(unsafeLoaderCondition())}})
	if err != nil {
		t.Fatal(err)
	}
	resp.VulnRulesVersion = "2026.12.1"
	raw, err = json.Marshal(resp)
	if err != nil {
		t.Fatal(err)
	}
	fields = nil
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"schema_version", "vuln_rules_version", "dependencies", "summary", "info_code", "info_message", "status"} {
		if _, ok := fields[k]; !ok {
			t.Errorf("response lacks %q: %s", k, raw)
		}
	}
	var deps []map[string]json.RawMessage
	if err := json.Unmarshal(fields["dependencies"], &deps); err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"purl", "version", "direct", "info_code", "advisories"} {
		if _, ok := deps[0][k]; !ok {
			t.Errorf("dependency lacks %q: %s", k, raw)
		}
	}
	var back2 Response
	if err := json.Unmarshal(raw, &back2); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(back2, resp) {
		t.Fatalf("response round trip:\n got %+v\nwant %+v", back2, resp)
	}
}
