// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"regexp"
	"strings"

	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

// propertyValue reads direct calls, never scalar variants or representative
// chains: even calls on the same line can pass different options.
func (f *StitchFacts) propertyValue(a *ArgValue, ap *argProbe) (Outcome, string) {
	if len(ap.probes) != 1 || len(ap.calls) != 1 || a.Index == nil || *a.Index < 0 {
		return Undetermined, "need a unique target and argument position"
	}
	p := ap.probes[0]
	if p.function != a.Target || ecosystemOf(p.component.Purl) != affected.NPM {
		return Undetermined, "need an exact npm target"
	}
	if o, _ := f.reach(p); o != Met {
		return Undetermined, "no certain route to target"
	}
	selectors := f.outcome.Result.SelectorValues()
	if ap.calls[0] >= len(selectors) {
		return Undetermined, "call sites unavailable"
	}
	s := selectors[ap.calls[0]]
	complete := !s.SitesTruncated && !s.Truncated && !f.partial[p.served] && !f.closure.ViaMissing[p.component]
	var sites []ConditionSite
	var outcomes []Outcome
	for _, in := range s.Sites {
		site := a.propertySite(in)
		sites = append(sites, site)
		outcomes = append(outcomes, site.Outcome)
	}
	f.sites[a.key()] = sites
	detail := "direct option literals"
	if !complete {
		detail += "; incomplete search"
	}
	return fold(outcomes, complete), detail
}

func (a *ArgValue) propertySite(in gf.SelectorSite) ConditionSite {
	site := ConditionSite{Component: in.Component.String(), Function: in.Function, Line: in.Line,
		Target: a.Target, Source: SiteNonconstant, Outcome: Undetermined}
	if in.Reachability != gf.ReachabilityReachable || in.Fallback || in.UnresolvedReason != "" ||
		in.Call == nil || in.Function == "" || in.Component.Purl == "" {
		return site
	}
	// A gap can hide a spread that shifts the requested position.
	for i, arg := range in.Call.Parameters {
		if arg.ParameterIndex != i || arg.Keyword != "" || (i <= *a.Index && strings.TrimSpace(arg.ArgumentExpression) == "") {
			return site
		}
	}
	arg, status := argumentOf(in.Call, a)
	switch status {
	case argAbsent:
		site.Source = SiteAbsent
	case argSpread:
		site.Source = SiteSpread
	case argFound:
		if value := literalBoolean(arg.ArgumentExpression, a.Property); value != "" {
			site.Source, site.Value, site.Outcome = SiteConstant, value, a.judge(value)
		}
	}
	return site
}

var propertyName = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$]*$`)
var simpleScalar = regexp.MustCompile(`^(true|false|null|0|[1-9][0-9]*|'[a-zA-Z0-9 _.-]*'|"[a-zA-Z0-9 _.-]*")$`)

func simpleProperty(s string) bool {
	return s != "__proto__" && propertyName.MatchString(s)
}

// literalBoolean accepts the entire object or nothing. No accepted key or
// value can contain a comma or colon, so splitting cannot skip an override.
func literalBoolean(expr, property string) string {
	if len(expr) > 4096 {
		return ""
	}
	obj := strings.TrimSpace(expr)
	if len(obj) < 2 || obj[0] != '{' || obj[len(obj)-1] != '}' {
		return ""
	}
	body := strings.TrimSuffix(strings.TrimSpace(obj[1:len(obj)-1]), ",")
	var value string
	seen := map[string]bool{}
	for pair := range strings.SplitSeq(body, ",") {
		key, raw, ok := strings.Cut(pair, ":")
		key, raw = strings.TrimSpace(key), strings.TrimSpace(raw)
		if len(key) >= 2 && (key[0] == '"' || key[0] == '\'') && key[len(key)-1] == key[0] {
			key = key[1 : len(key)-1]
		}
		if !ok || !simpleProperty(key) || seen[key] || !simpleScalar.MatchString(raw) {
			return ""
		}
		seen[key] = true
		if key == property && (raw == "true" || raw == "false") {
			value = raw
		}
	}
	return value
}
