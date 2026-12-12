// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"strings"
	"testing"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

func TestLoadBooleanProperty(t *testing.T) {
	for _, tc := range []struct {
		ecosystem, fields string
		valid             bool
	}{
		{"npm", "index: 1, property: strict, in: [true], not_in: ['false']", true},
		{"npm", "keyword: strict, in: [true]", true},
		{"pypi", "index: 1, property: strict, in: [true]", false},
		{"npm", "index: -1, property: strict, in: [true]", false},
		{"npm", "property: strict, in: [true]", false},
		{"npm", "index: 1, keyword: strict, property: strict, in: [true]", false},
		{"npm", "index: 1, property: opts.strict, in: [true]", false},
		{"npm", "index: 1, property: '', in: [true]", false},
		{"npm", "index: 1, property: strict, in: [1]", false},
		{"npm", "index: 1, property: strict, in: [true], not_in: [true]", false},
		{"npm", "index: 1, property: strict, not_in: [nope]", false},
		{"npm", "index: 1, property: strict, in: [true], if_absent: met", false},
		{"npm", "index: 1, property: strict, in: [true], nonconstant: not_met", false},
	} {
		body := strings.Replace(validBody, "pypi", tc.ecosystem, 1) +
			"    conditions: {not: {all: [{arg_value: {target: acme/index.draw, " + tc.fields + "}}]}}\n"
		set, err := loadOne(t, "vuln.X-1", body)
		if err != nil || (len(set.Cards) == 1) != tc.valid || (len(set.Invalid) == 1) == tc.valid {
			t.Errorf("%s %s: set = %+v, err = %v", tc.ecosystem, tc.fields, set, err)
		}
	}
}

const optionTarget = "acme/index.draw"

func optionFacts(t *testing.T, cond *Condition, expressions ...string) *StitchFacts {
	t.Helper()
	key := ComponentKey{Purl: "pkg:npm/acme", Version: "0.1.0"}
	frags := map[ComponentKey]Fragment{key: {Component: key, Functions: []Function{{Signature: optionTarget}}}}
	plan, probed := PlanConditions(frags, []*Condition{cond})
	var calls []appCall
	for _, expr := range expressions {
		args := []gf.Parameter{opaque(0, "data")}
		if expr != "" {
			args = append(args, opaque(1, expr))
		}
		calls = append(calls, appCall{caller: "app.run", target: optionTarget, line: 7, args: args})
	}
	cl := appreach.NewClosure(appreach.Input{Keys: []ComponentKey{key}, Direct: []string{key.Purl}, Fragments: probed, CallSites: appSites(calls...)})
	out, err := cl.Run(t.Context(), appreach.RunConfig{SelectorCalls: plan.Calls, IncludeCallChains: true})
	if err != nil {
		t.Fatal(err)
	}
	return plan.Facts(cl, out)
}

func optionCondition(property string) Condition {
	index := 1
	return Condition{ArgValue: &ArgValue{Target: optionTarget, Index: &index, Property: property, In: []string{"true"}}}
}

func TestBooleanPropertyDirectCalls(t *testing.T) {
	cond := optionCondition("strict")
	const yes, no = `{strict:true}`, `{ "strict": false, label: 'private', }`
	for _, tc := range []struct {
		exprs []string
		want  Outcome
	}{
		{[]string{yes}, Met},
		{[]string{no}, NotMet},
		{[]string{yes, no}, Met},
		{[]string{no, yes}, Met},
		{[]string{no, "options"}, Undetermined},
		{[]string{"options", yes}, Met},
		{[]string{""}, Undetermined},
		{[]string{"...args"}, Undetermined},
	} {
		got, results := cond.Evaluate(optionFacts(t, &cond, tc.exprs...))
		if got != tc.want || len(results[0].Sites) != len(tc.exprs) {
			t.Fatalf("%v got %s, want %s: %+v", tc.exprs, got, tc.want, results)
		}
		for _, site := range results[0].Sites {
			if site.ArgumentExpression != "" || (site.Value != "" && site.Value != "true" && site.Value != "false") {
				t.Fatalf("unexpected object evidence: %+v", site)
			}
		}
	}
}

func TestBooleanPropertyRejectsUncertainLiterals(t *testing.T) {
	for _, expr := range []string{
		"{}", "{other:true}", "{strict:'false'}", "{strict:flag}", "{strict}", "{strict:false, ...obj}",
		"{strict:false, 'strict':true}", "{strict:false, [key]:true}", "{strict:false, __proto__:null}",
		"{strict:false, other:{}}", "{strict:false /* comment */}", "{strict:false, re:/x/}",
		"{strict:false, tpl:`x`}", "{strict:false,extra:fn()}", "{strict:false} || obj",
		"{strict:false," + strings.Repeat(" ", 4096) + "}",
	} {
		if got := literalBoolean(expr, "strict"); got != "" {
			t.Errorf("%q = %s", expr, got)
		}
	}
}

func TestBooleanPropertyIncompleteSearch(t *testing.T) {
	cond := optionCondition("strict")
	for name, change := range map[string]func(*gf.SelectorValues){
		"truncated":          func(s *gf.SelectorValues) { s.SitesTruncated = true },
		"ambiguous":          func(s *gf.SelectorValues) { s.Sites[0].Reachability = gf.ReachabilityUnknown },
		"fallback":           func(s *gf.SelectorValues) { s.Sites[0].Fallback = true },
		"missing call":       func(s *gf.SelectorValues) { s.Sites[0].Call = nil },
		"spread before":      func(s *gf.SelectorValues) { s.Sites[0].Call.Parameters[0].ArgumentExpression = "...data" },
		"missing argument":   func(s *gf.SelectorValues) { s.Sites[0].Call.Parameters = s.Sites[0].Call.Parameters[1:] },
		"missing expression": func(s *gf.SelectorValues) { s.Sites[0].Call.Parameters[0].ArgumentExpression = "" },
		"scalar only": func(s *gf.SelectorValues) {
			s.Sites = nil
			s.Variants = []gf.SelectorVariant{{Reachability: gf.ReachabilityReachable, Parameters: []gf.Parameter{pos(0, "true")}}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := optionFacts(t, &cond, "{strict:false}")
			change(&f.outcome.Result.SelectorValues()[0])
			if got, results := cond.Evaluate(f); got != Undetermined {
				t.Fatalf("%s: %+v", got, results)
			}
		})
	}
}

func TestBooleanPropertySeparateFromKeyword(t *testing.T) {
	legacy := optionCondition("")
	legacy.ArgValue.Keyword = "strict"
	legacy.ArgValue.Nonconstant = Undetermined
	cond := Condition{All: []Condition{optionCondition("strict"), optionCondition("verbose"), legacy}}
	f := optionFacts(t, &cond, "{strict:false,verbose:true}")
	_, r := cond.Evaluate(f)
	if len(f.plan.Calls) != 3 || f.plan.Calls[2].CollectSites || r[0].Subject != optionTarget+" index 1 property strict" ||
		r[0].Outcome != NotMet || r[1].Outcome != Met || r[2].Outcome != Undetermined || r[2].Subject != optionTarget+" keyword strict index 1" {
		t.Fatalf("mixed probes: %+v", r)
	}
}

func TestBooleanPropertyNeedsCompleteSearchOnlyForNegative(t *testing.T) {
	cond := optionCondition("strict")
	for _, tc := range []struct {
		expr string
		want Outcome
	}{
		{"{strict:false}", Undetermined},
		{"{strict:true}", Met},
	} {
		f := optionFacts(t, &cond, tc.expr)
		p := f.plan.args[cond.ArgValue.key()].probes[0]
		f.partial[p.served] = true
		if got, results := cond.Evaluate(f); got != tc.want {
			t.Errorf("partial search: %s, want %s: %+v", got, tc.want, results)
		}
		f.partial[p.served] = false
		f.outcome.Result.SelectorValues()[0].SitesTruncated = true
		if got, results := cond.Evaluate(f); got != tc.want {
			t.Errorf("truncated sites: %s, want %s: %+v", got, tc.want, results)
		}
	}
}

func TestBooleanPropertyNeedsUniqueExactTarget(t *testing.T) {
	cond := optionCondition("strict")
	for name, change := range map[string]func(*argProbe){
		"multiple": func(ap *argProbe) {
			ap.probes = append(ap.probes, ap.probes[0])
			ap.calls = append(ap.calls, ap.calls[0])
		},
		"other ecosystem": func(ap *argProbe) { ap.probes[0].component.Purl = "pkg:pypi/acme" },
		"canonical alias": func(ap *argProbe) { ap.probes[0].function = "acme/other.draw" },
	} {
		t.Run(name, func(t *testing.T) {
			f := optionFacts(t, &cond, "{strict:false}")
			change(f.plan.args[cond.ArgValue.key()])
			if got, results := cond.Evaluate(f); got != Undetermined {
				t.Fatalf("ambiguous target: %s: %+v", got, results)
			}
		})
	}
}
