// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"context"
	"errors"
	"testing"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

func yamlInput(cards []*Card, calls ...appCall) Input {
	return Input{
		Dependencies: []appreach.Dependency{{Purl: yamlKey.Purl, Version: yamlKey.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version)},
		CallSites:    appSites(calls...),
		Cards:        &CardSet{Cards: cards},
	}
}

func only(t *testing.T, r *Report) AdvisoryVerdict {
	t.Helper()
	if len(r.Verdicts) != 1 {
		t.Fatalf("verdicts = %+v", r.Verdicts)
	}
	return r.Verdicts[0]
}

func loadCall(args ...gf.Parameter) appCall {
	return appCall{caller: "app.main.run", target: fnLoad, line: 12, args: args}
}

func TestAnalyzeVerdicts(t *testing.T) {
	cases := []struct {
		name       string
		calls      []appCall
		wantVerdic Verdict
		wantReason string
		chains     bool
	}{
		{"unsafe Loader: reachable", []appCall{loadCall(opaque(0, "f"), keyword(1, "Loader", "yaml.UnsafeLoader"))}, Reachable, "", true},
		{"full_load: reachable", []appCall{{caller: "app.main.run", target: fnFullLoad, line: 9, args: []gf.Parameter{opaque(0, "f")}}}, Reachable, "", true},
		{"loader unreadable: conditional", []appCall{loadCall(opaque(0, "f"), opaqueKeyword(1, "Loader", "chosen"))}, Conditional, "", true},
		{"safe Loader: conditions not met", []appCall{loadCall(opaque(0, "f"), keyword(1, "Loader", "yaml.SafeLoader"))}, Unreachable, ReasonConditionsNotMet, true},
		{"dump only: unreachable", []appCall{{caller: "app.main.run", target: fnDump, line: 3, args: []gf.Parameter{opaque(0, "d")}}}, Unreachable, "", false},
		{"no calls into yaml", []appCall{{caller: "app.main.run", target: "json.dumps", line: 3}}, Unreachable, "", false},
		{"name-only call: unknown", []appCall{{caller: "app.main.run", target: fnLoad, line: 12, resolution: gf.ResolutionNameOnly,
			args: []gf.Parameter{opaque(0, "f"), keyword(1, "Loader", "yaml.UnsafeLoader")}}}, Unknown, appreach.ReasonUnresolvedDispatch, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r, err := Analyze(context.Background(), yamlInput([]*Card{yamlCard(unsafeLoaderCondition())}, tc.calls...))
			if err != nil {
				t.Fatal(err)
			}
			v := only(t, r)
			if v.Verdict != tc.wantVerdic || v.Reason != tc.wantReason {
				t.Errorf("verdict = %s (%s), want %s (%s); %+v", v.Verdict, v.Reason, tc.wantVerdic, tc.wantReason, v)
			}
			if tc.chains != (len(v.CallChains) > 0) {
				t.Errorf("chains = %d, want some: %v", len(v.CallChains), tc.chains)
			}
			if r.Summary[tc.wantVerdic] != 1 {
				t.Errorf("summary = %v", r.Summary)
			}
			if v.Purl != yamlKey.Purl || v.Version != "5.3.1" || v.Advisory != "GHSA-8q59-q68h-6hv4" || !v.Direct || v.Severity != "HIGH" {
				t.Errorf("identity = %+v", v)
			}
		})
	}
}

func TestAnalyzeReportsChainsAndConditions(t *testing.T) {
	calls := []appCall{loadCall(opaque(0, "f"), keyword(1, "Loader", "yaml.UnsafeLoader"))}
	r, err := Analyze(context.Background(), yamlInput([]*Card{yamlCard(unsafeLoaderCondition())}, calls...))
	if err != nil {
		t.Fatal(err)
	}
	v := only(t, r)
	if v.ConditionsOutcome != Met || len(v.Conditions) != 2 {
		t.Fatalf("conditions = %s %+v", v.ConditionsOutcome, v.Conditions)
	}
	if v.Conditions[0].Kind != KindCallPresent || v.Conditions[0].Outcome != NotMet ||
		v.Conditions[1].Kind != KindArgValue || v.Conditions[1].Outcome != Met {
		t.Errorf("leaves = %+v", v.Conditions)
	}
	if len(v.Targets) != 2 || v.Targets[0].Reachability != appreach.VerdictReachable || v.Targets[1].Reachability != appreach.VerdictReachable {
		t.Errorf("targets = %+v", v.Targets)
	}
	// Both targets are reached from app.main.run; the shortest chain is to the trigger.
	chain := v.CallChains[0]
	if chain.Target != fnLoad || chain.Role != RoleTrigger || len(chain.Frames) != 2 ||
		chain.Frames[0].Component != "pkg:generic/project" || chain.Frames[0].Function != "app.main.run" ||
		chain.Frames[1].Component != "pkg:pypi/pyyaml@5.3.1" || chain.Frames[1].File != "yaml/__init__.py" || chain.Frames[1].Line != 70 {
		t.Errorf("chain = %+v", chain)
	}
	if len(v.CallChains) != 2 || len(v.CallChains[1].Frames) != 3 || v.CallChains[1].Target != fnMake {
		t.Errorf("chains = %+v", v.CallChains)
	}
}

func TestAnalyzeChainCap(t *testing.T) {
	in := yamlInput([]*Card{yamlCard(nil)}, loadCall(opaque(0, "f"), pos(1, "Loader")))
	in.MaxChains = 1
	r, err := Analyze(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	v := only(t, r)
	if v.Verdict != Reachable || len(v.CallChains) != 1 || v.ConditionsOutcome != "" || v.Conditions != nil {
		t.Errorf("verdict = %+v", v)
	}
}

// A card with no conditions is reachable whenever a target is.
func TestAnalyzeUnconditionalCard(t *testing.T) {
	r, err := Analyze(context.Background(), yamlInput([]*Card{yamlCard(nil)}, loadCall(opaque(0, "f"))))
	if err != nil {
		t.Fatal(err)
	}
	if v := only(t, r); v.Verdict != Reachable {
		t.Errorf("verdict = %+v", v)
	}
}

func dumpOnly() appCall {
	return appCall{caller: "app.main.run", target: fnDump, line: 3, args: []gf.Parameter{opaque(0, "d")}}
}

// The fail-closed rule: nothing that weakens the evidence may end as unreachable.
func TestAnalyzeFailClosed(t *testing.T) {
	t.Run("partial card with no chain", func(t *testing.T) {
		c := yamlCard(nil)
		c.Provenance.Partial = true
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unknown || v.Reason != ReasonPartialCard || !v.Partial {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a target the generator left unresolved that this graph has", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets[0].Unresolved, c.Provenance.Partial = true, true
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unreachable || v.Partial {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a target the generator left unresolved that this graph lacks too", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets = append(c.Targets, Target{Function: "yaml.gone", Role: RoleTrigger, Unresolved: true})
		c.Provenance.Partial = true
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unknown || v.Reason != ReasonPartialCard || !v.Partial {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a target the graph lacks", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets = append(c.Targets, Target{Function: "yaml.gone", Role: RoleTrigger})
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unknown || v.Reason != ReasonUnresolvedTargets || !v.Partial {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a target the graph lacks, with a chain on the others", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets = append(c.Targets, Target{Function: "yaml.gone", Role: RoleTrigger})
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, loadCall(opaque(0, "f")))))
		if v.Verdict != Reachable || !v.Partial {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("lenient resolution with no chain", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets = []Target{{Function: "yaml.(load)#2", Role: RoleTrigger}} // the graph key is yaml.load
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unknown || v.Reason != ReasonLenientTargetResolution || !v.Targets[0].Lenient {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("lenient resolution with a chain is still reachable", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets = []Target{{Function: "yaml.(load)#2", Role: RoleTrigger}}
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, loadCall(opaque(0, "f")))))
		if v.Verdict != Reachable {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("no target resolves", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets = []Target{{Function: "yaml.gone", Role: RoleTrigger}}
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unknown || v.Reason != ReasonUnresolvedTargets {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a partial card with no targets at all", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets, c.Provenance.Partial = nil, true
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, loadCall(opaque(0, "f")))))
		if v.Verdict != Unknown || v.Reason != ReasonPartialCard {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("affected range that cannot be decided", func(t *testing.T) {
		c := yamlCard(nil)
		c.Affected = affected.Affected{Ranges: []affected.Range{{Type: affected.TypeGit, Events: []affected.Event{{Introduced: "0"}}}}}
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unknown || v.Reason != ReasonAffectedRangeUnknown {
			t.Errorf("verdict = %+v", v)
		}
		// With a chain it is analyzed like any other.
		v = only(t, mustAnalyze(t, yamlInput([]*Card{c}, loadCall(opaque(0, "f")))))
		if v.Verdict != Reachable {
			t.Errorf("verdict with chain = %+v", v)
		}
	})
	t.Run("conditions not met on a partial card are not unreachable", func(t *testing.T) {
		c := yamlCard(unsafeLoaderCondition())
		c.Provenance.Partial = true
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, loadCall(opaque(0, "f"), keyword(1, "Loader", "yaml.SafeLoader")))))
		if v.Verdict != Conditional || v.Reason != ReasonConditionsNotMetPartial {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("dependency without a graph", func(t *testing.T) {
		in := yamlInput([]*Card{yamlCard(nil)}, dumpOnly())
		in.Fragments = nil
		v := only(t, mustAnalyze(t, in))
		if v.Verdict != Unknown || v.Reason != ReasonDependencyWithoutGraph {
			t.Errorf("verdict = %+v", v)
		}
	})
}

func mustAnalyze(t *testing.T, in Input) *Report {
	t.Helper()
	r, err := Analyze(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestAnalyzeVersionAndCoverage(t *testing.T) {
	// 5.4 is fixed: no verdict, listed apart.
	in := yamlInput([]*Card{yamlCard(nil)}, loadCall(opaque(0, "f")))
	in.Dependencies[0].Version = "5.4"
	in.Fragments = map[ComponentKey]Fragment{{Purl: yamlKey.Purl, Version: "5.4"}: yamlFragment("5.4")}
	r := mustAnalyze(t, in)
	if len(r.Verdicts) != 0 || len(r.NotAffectedVersion) != 1 || r.NotAffectedVersion[0].Advisory != "GHSA-8q59-q68h-6hv4" ||
		r.NotAffectedVersion[0].Version != "5.4" || r.NotAffectedVersion[0].Aliases[0] != "CVE-2020-14343" {
		t.Errorf("report = %+v", r)
	}

	// An advisory the caller knows about and no card covers: not analyzed.
	// One a card covers, by alias, is not repeated.
	in = yamlInput([]*Card{yamlCard(nil)}, dumpOnly())
	in.KnownAdvisories = map[ComponentKey][]string{yamlKey: {"CVE-2020-14343", "PYSEC-2021-1", "GHSA-8q59-q68h-6hv4"}}
	r = mustAnalyze(t, in)
	if len(r.Verdicts) != 2 || r.Summary[NotAnalyzed] != 1 || r.Summary[Unreachable] != 1 {
		t.Fatalf("report = %+v", r)
	}
	if v := r.Verdicts[1]; v.Advisory != "PYSEC-2021-1" || v.Verdict != NotAnalyzed || v.Reason != ReasonNoCard {
		t.Errorf("not analyzed = %+v", v)
	}

	// A card for a version of a PyPI package spelled non-canonically.
	in = yamlInput([]*Card{yamlCard(nil)}, loadCall(opaque(0, "f")))
	in.Dependencies[0].Purl = "pkg:pypi/PyYAML"
	r = mustAnalyze(t, in)
	if v := only(t, r); v.Verdict != Reachable || v.Purl != "pkg:pypi/pyyaml" {
		t.Errorf("verdict = %+v", v)
	}
}

func TestAnalyzeRejectsBadInput(t *testing.T) {
	in := yamlInput(nil)
	in.CallSites = nil
	if _, err := Analyze(context.Background(), in); !errors.Is(err, ErrInvalidInput) {
		t.Errorf("no call sites: %v", err)
	}
	in = yamlInput(nil)
	in.Dependencies = nil
	if _, err := Analyze(context.Background(), in); !errors.Is(err, ErrInvalidInput) || !errors.Is(err, appreach.ErrInvalidClosure) {
		t.Errorf("no dependencies: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := Analyze(ctx, yamlInput([]*Card{yamlCard(nil)}, dumpOnly())); !errors.Is(err, context.Canceled) {
		t.Errorf("canceled: %v", err)
	}
}

// Two cards of one dependency share the stitch, and a dependency nothing
// calls through is unreachable.
func TestAnalyzeSeveralCards(t *testing.T) {
	other := yamlCard(nil)
	other.RuleID, other.Advisory, other.Aliases = "vuln.GHSA-other", "GHSA-other", nil
	other.Targets = []Target{{Function: fnDump, Role: RoleTrigger}}
	r := mustAnalyze(t, yamlInput([]*Card{yamlCard(nil), other}, loadCall(opaque(0, "f"))))
	if len(r.Verdicts) != 2 || r.Verdicts[0].Advisory != "GHSA-8q59-q68h-6hv4" || r.Verdicts[0].Verdict != Reachable ||
		r.Verdicts[1].Advisory != "GHSA-other" || r.Verdicts[1].Verdict != Unreachable {
		t.Errorf("verdicts = %+v", r.Verdicts)
	}
}

func TestNoSinkCardIsNotAnalyzed(t *testing.T) {
	c := yamlCard(nil)
	c.Targets = nil
	c.Provenance.NoSink = "the fix only bumps the bundled libyaml"
	r := mustAnalyze(t, yamlInput([]*Card{c}, loadCall(opaque(0, "f"), keyword(1, "Loader", "yaml.UnsafeLoader"))))
	v := only(t, r)
	if v.Verdict != NotAnalyzed || v.Reason != ReasonNoSink || v.Advisory != "GHSA-8q59-q68h-6hv4" || r.Summary[NotAnalyzed] != 1 {
		t.Fatalf("verdict = %+v, summary = %v", v, r.Summary)
	}
}

// A dependency the application never enters runs none of its code, so a card
// on it is unreachable even when targets are missing from the graph, as long
// as every component of the closure has a graph: one without could call it.
func TestAnalyzeDependencyNotEntered(t *testing.T) {
	jsonOnly := appCall{caller: "app.main.run", target: "json.dumps", line: 3}
	t.Run("partial card", func(t *testing.T) {
		c := yamlCard(nil)
		c.Provenance.Partial = true
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, jsonOnly)))
		if v.Verdict != Unreachable || v.Reason != ReasonDependencyNotEntered || !v.Partial {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a target the graph lacks", func(t *testing.T) {
		c := yamlCard(nil)
		c.Targets = append(c.Targets, Target{Function: "yaml.gone", Role: RoleTrigger})
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, jsonOnly)))
		if v.Verdict != Unreachable || v.Reason != ReasonDependencyNotEntered {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a partial card the application enters stays unknown", func(t *testing.T) {
		c := yamlCard(nil)
		c.Provenance.Partial = true
		v := only(t, mustAnalyze(t, yamlInput([]*Card{c}, dumpOnly())))
		if v.Verdict != Unknown || v.Reason != ReasonPartialCard {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a closure component without a graph could enter it", func(t *testing.T) {
		c := yamlCard(nil)
		c.Provenance.Partial = true
		in := yamlInput([]*Card{c}, jsonOnly)
		in.Dependencies = append(in.Dependencies, appreach.Dependency{Purl: "pkg:pypi/native-ext", Version: "1.0.0", Direct: true})
		v := only(t, mustAnalyze(t, in))
		if v.Verdict != Unknown || v.Reason != ReasonPartialCard {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("a complete card keeps its plain unreachable", func(t *testing.T) {
		v := only(t, mustAnalyze(t, yamlInput([]*Card{yamlCard(nil)}, jsonOnly)))
		if v.Verdict != Unreachable || v.Reason != "" {
			t.Errorf("verdict = %+v", v)
		}
	})
}
