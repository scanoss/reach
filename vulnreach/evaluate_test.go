// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"context"
	"strings"
	"testing"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

// fakeFacts answers each leaf from a table keyed by its subject.
type fakeFacts map[string]Outcome

func (f fakeFacts) CallPresent(s string) (Outcome, string) { return f[s], "" }
func (f fakeFacts) ArgValue(a *ArgValue) (Outcome, string) { return f[a.Target], "" }

func call(s string) Condition { return Condition{CallPresent: s} }

func TestEvaluateThreeValued(t *testing.T) {
	m, n, u := "m", "n", "u"
	facts := fakeFacts{m: Met, n: NotMet, u: Undetermined}
	not := func(c Condition) Condition { return Condition{Not: &c} }
	cases := []struct {
		name string
		cond Condition
		want Outcome
	}{
		{"leaf met", call(m), Met},
		{"leaf not met", call(n), NotMet},
		{"any: one met wins over undetermined", Condition{Any: []Condition{call(u), call(m)}}, Met},
		{"any: undetermined beats not_met", Condition{Any: []Condition{call(n), call(u)}}, Undetermined},
		{"any: all not met", Condition{Any: []Condition{call(n), call(n)}}, NotMet},
		{"all: one not_met wins over undetermined", Condition{All: []Condition{call(u), call(n)}}, NotMet},
		{"all: undetermined beats met", Condition{All: []Condition{call(m), call(u)}}, Undetermined},
		{"all: all met", Condition{All: []Condition{call(m), call(m)}}, Met},
		{"not met", not(call(m)), NotMet},
		{"not not_met", not(call(n)), Met},
		{"not undetermined stays", not(call(u)), Undetermined},
		{"nested", Condition{All: []Condition{call(m), not(Condition{Any: []Condition{call(n), call(n)}})}}, Met},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, leaves := tc.cond.Evaluate(facts)
			if got != tc.want {
				t.Errorf("outcome = %s, want %s", got, tc.want)
			}
			// Short-circuit would hide a leaf from the report.
			if want := len(strings.Fields(strings.Join(leafSymbols(&tc.cond), " "))); len(leaves) != want {
				t.Errorf("reported %d leaves, tree has %d", len(leaves), want)
			}
		})
	}
	if o, leaves := (*Condition)(nil).Evaluate(facts); o != Met || leaves != nil {
		t.Errorf("no conditions = %s %v, want met", o, leaves)
	}
}

func leafSymbols(c *Condition) []string {
	calls, _ := c.leaves()
	return calls
}

// runFacts stitches one application over the pyyaml fixture, probing cond,
// and returns the facts to evaluate it with.
func runFacts(t *testing.T, cond *Condition, calls ...appCall) *StitchFacts {
	t.Helper()
	frags := map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version)}
	plan, probed := PlanConditions(frags, []*Condition{cond})
	closure := appreach.NewClosure(appreach.Input{
		Keys: []ComponentKey{yamlKey}, Direct: []string{yamlKey.Purl}, Fragments: probed, CallSites: appSites(calls...),
	})
	out, err := closure.Run(context.Background(), appreach.RunConfig{SelectorCalls: plan.Calls, IncludeCallChains: true})
	if err != nil {
		t.Fatal(err)
	}
	return plan.Facts(closure, out)
}

func TestConditionsOverTheStitch(t *testing.T) {
	cond := unsafeLoaderCondition()
	load := func(args ...gf.Parameter) appCall {
		return appCall{caller: "app.main.run", target: fnLoad, line: 12, args: args}
	}
	cases := []struct {
		name  string
		calls []appCall
		want  Outcome
	}{
		{"keyword unsafe loader", []appCall{load(opaque(0, "f"), keyword(1, "Loader", "yaml.UnsafeLoader"))}, Met},
		{"positional unsafe loader", []appCall{load(opaque(0, "f"), pos(1, "Loader"))}, Met},
		{"quoted qualified spelling", []appCall{load(opaque(0, "f"), pos(1, `"yaml.FullLoader"`))}, Met},
		{"safe loader only", []appCall{load(opaque(0, "f"), keyword(1, "Loader", "yaml.SafeLoader"))}, NotMet},
		{"loader not passed", []appCall{load(opaque(0, "f"))}, Met}, // if_absent: met
		{"loader is a variable", []appCall{load(opaque(0, "f"), opaqueKeyword(1, "Loader", "chosen"))}, Undetermined},
		// A class outside yaml, or a bare name, may extend a listed loader.
		{"loader of the application", []appCall{load(opaque(0, "f"), keyword(1, "Loader", "app.loaders.MyLoader"))}, Undetermined},
		{"bare loader name", []appCall{load(opaque(0, "f"), keyword(1, "Loader", "MyLoader"))}, Undetermined},
		{"safe and unsafe call sites", []appCall{
			load(opaque(0, "f"), pos(1, "yaml.SafeLoader")),
			{caller: "app.main.other", target: fnLoad, line: 30, args: []gf.Parameter{opaque(0, "f"), pos(1, "UnsafeLoader")}},
		}, Met},
		{"safe and variable call sites", []appCall{
			load(opaque(0, "f"), pos(1, "yaml.SafeLoader")),
			{caller: "app.main.other", target: fnLoad, line: 30, args: []gf.Parameter{opaque(0, "f"), opaque(1, "chosen")}},
		}, Undetermined},
		{"full_load is called", []appCall{{caller: "app.main.run", target: fnFullLoad, line: 9, args: []gf.Parameter{opaque(0, "f")}}}, Met},
		{"safe_load is called: load runs with SafeLoader", []appCall{{caller: "app.main.run", target: fnSafeLoad, line: 9, args: []gf.Parameter{opaque(0, "f")}}}, NotMet},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			facts := runFacts(t, cond, tc.calls...)
			got, leaves := cond.Evaluate(facts)
			if got != tc.want {
				t.Errorf("outcome = %s, want %s; leaves %+v", got, tc.want, leaves)
			}
			if len(leaves) != 2 || leaves[0].Kind != KindCallPresent || leaves[1].Kind != KindArgValue {
				t.Errorf("leaves = %+v", leaves)
			}
		})
	}
}

func TestCallPresentOverTheStitch(t *testing.T) {
	cond := &Condition{CallPresent: fnFullLoad}
	reached := runFacts(t, cond, appCall{caller: "app.main.run", target: fnFullLoad, line: 9, args: []gf.Parameter{opaque(0, "f")}})
	if o, _ := reached.CallPresent(fnFullLoad); o != Met {
		t.Errorf("called = %s", o)
	}
	absent := runFacts(t, cond, appCall{caller: "app.main.run", target: fnDump, line: 9, args: []gf.Parameter{opaque(0, "d")}})
	if o, _ := absent.CallPresent(fnFullLoad); o != NotMet {
		t.Errorf("not called = %s", o)
	}
	// A symbol the closure does not declare: undetermined, unless the
	// application calls it itself.
	outside := &Condition{CallPresent: "os.system"}
	if o, _ := runFacts(t, outside, appCall{caller: "app.main.run", target: fnDump, line: 9}).CallPresent("os.system"); o != Undetermined {
		t.Errorf("undeclared, not called by the app = %s", o)
	}
	if o, _ := runFacts(t, outside, appCall{caller: "app.main.run", target: "os.system", line: 9}).CallPresent("os.system"); o != Met {
		t.Errorf("undeclared, called by the app = %s", o)
	}
	// An argument condition on a function the closure lacks decides nothing.
	missing := &Condition{ArgValue: &ArgValue{Target: "yaml.nowhere", Keyword: "k", In: []string{"x"}}}
	if o, _ := runFacts(t, missing, appCall{caller: "app.main.run", target: fnDump, line: 9}).ArgValue(missing.ArgValue); o != Undetermined {
		t.Errorf("missing target = %s", o)
	}
}

// A value a wrapper in the application forwards is traced through its
// callers: the stitch follows the PARAMETER up to the constant.
func TestArgValueThroughAWrapper(t *testing.T) {
	cond := unsafeLoaderCondition()
	// The wrapper lives in a second library, so its parameter provenance is
	// part of a fragment the stitch can trace through.
	wrapKey := ComponentKey{Purl: "pkg:pypi/wrap", Version: "1.0"}
	zero, one := 0, 1
	wrap := Fragment{
		Component: wrapKey,
		Functions: []Function{{Signature: "wrap.parse"}},
		ExternalCalls: []gf.ExternalCall{{
			Caller: "wrap.parse", TargetSignature: fnLoad, Resolution: gf.ResolutionExact, MethodName: "load", Arity: 2, CallSite: 4,
			EntryCall: &gf.CallSite{Line: 4, Parameters: []gf.Parameter{
				{ParameterIndex: 0, ArgumentExpression: "s", SourceNodes: []gf.SourceNode{{Type: "PARAMETER", Name: "s", ParameterIndex: &zero}}},
				{ParameterIndex: 1, ArgumentExpression: "kind", SourceNodes: []gf.SourceNode{{Type: "PARAMETER", Name: "kind", ParameterIndex: &one}}},
			}},
		}},
	}
	run := func(loader string) Outcome {
		frags := map[ComponentKey]Fragment{yamlKey: yamlFragment(yamlKey.Version), wrapKey: wrap}
		plan, probed := PlanConditions(frags, []*Condition{cond})
		closure := appreach.NewClosure(appreach.Input{
			Keys: []ComponentKey{yamlKey, wrapKey}, Direct: []string{wrapKey.Purl},
			Edges:     map[ComponentKey][]ComponentKey{wrapKey: {yamlKey}},
			Fragments: probed,
			CallSites: appSites(appCall{caller: "app.main.run", target: "wrap.parse", line: 7, args: []gf.Parameter{opaque(0, "f"), pos(1, loader)}}),
		})
		out, err := closure.Run(context.Background(), appreach.RunConfig{SelectorCalls: plan.Calls, IncludeCallChains: true})
		if err != nil {
			t.Fatal(err)
		}
		got, _ := cond.Evaluate(plan.Facts(closure, out))
		return got
	}
	if got := run("UnsafeLoader"); got != Met {
		t.Errorf("forwarded unsafe loader = %s", got)
	}
	if got := run("yaml.SafeLoader"); got != NotMet {
		t.Errorf("forwarded safe loader = %s", got)
	}
}

// A value missing from a condition's list rules the flaw out only when it is
// provably none of the listed values.
func TestKnownValue(t *testing.T) {
	for _, tt := range []struct {
		value, target string
		known         bool
	}{
		{`"md5"`, "hashlib.new", true},
		{"42", "x.f", true},
		{"None", "yaml.load", true},
		{"yaml.SafeLoader", "yaml.load", true},
		{"tls.VersionTLS13", "crypto/tls.Dial", true},
		{"Cipher.ENCRYPT_MODE", "javax.crypto.Cipher.init", true},
		{"app.loaders.MyLoader", "yaml.load", false},
		{"MyLoader", "yaml.load", false},
		{"", "yaml.load", false},
	} {
		if got := knownValue(tt.value, tt.target); got != tt.known {
			t.Errorf("knownValue(%q, %q) = %v, want %v", tt.value, tt.target, got, tt.known)
		}
	}
}
