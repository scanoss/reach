// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"sort"
	"strings"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

// Conditions are read from the same stitch that decides the card targets. The
// functions a condition names (a call_present symbol, an arg_value target) are
// annotated as probe targets, so the stitch says whether the entry-rooted
// application reaches them and over which call sites; arg_value also asks the
// stitch for the values callers pass (SelectorCalls). One stitch answers
// every card of the closure.

// probeRulePrefix starts the rule id of every probe annotation.
const probeRulePrefix = "vuln.probe@"

// SelectorCall is a call whose argument values the stitch traces.
type SelectorCall = gf.SelectorCall

// probe is one function of the closure a condition reads.
type probe struct {
	component ComponentKey
	function  string
	// id is the annotation's id on the fragment; served is the id the stitch
	// gives it.
	id, served string
	// lenient says the condition's key matched by canonical name.
	lenient bool
}

// argProbe is an arg_value condition's probes: the functions its target names
// and the selector call that traces the argument into each.
type argProbe struct {
	probes []*probe
	calls  []int // indexes into ConditionPlan.Calls, aligned with probes
}

// ConditionPlan is what a set of conditions needs from one stitch: probe
// annotations on the fragments and selector calls for RunConfig.
type ConditionPlan struct {
	// Calls go to RunConfig.SelectorCalls.
	Calls []SelectorCall

	calls map[string][]*probe
	args  map[argKey]*argProbe
}

// PlanConditions annotates, on a copy of fragments, the functions the
// conditions name, and returns the plan to read them back with. fragments
// are the closure's dependency fragments; conds may repeat a condition, which
// is probed once.
func PlanConditions(fragments map[ComponentKey]Fragment, conds []*Condition) (*ConditionPlan, map[ComponentKey]Fragment) {
	plan := &ConditionPlan{calls: map[string][]*probe{}, args: map[argKey]*argProbe{}}
	out := make(map[ComponentKey]Fragment, len(fragments))
	for k, f := range fragments {
		out[k] = f
	}
	indexes := make(map[ComponentKey]*functionIndex, len(fragments))
	native := map[ComponentKey]bool{}
	keys := make([]ComponentKey, 0, len(fragments))
	for k, f := range fragments {
		indexes[k] = newFunctionIndex(f)
		native[k] = gf.IsNativeFragment(f)
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool { return keys[i].String() < keys[j].String() })

	made := map[string]*probe{} // component|function -> probe
	resolve := func(symbol string) []*probe {
		var exact, lenient []*probe
		for _, k := range keys {
			fns, isLenient := indexes[k].resolve(symbol)
			if len(fns) == 0 && native[k] {
				// A C or C++ key carries its directory (lz4/lib.X), which a
				// condition cannot spell: the link name finds it.
				fns, isLenient = indexes[k].resolveLinkName(symbol)
			}
			for _, fn := range fns {
				id := k.String() + "|" + fn
				p := made[id]
				if p == nil {
					rule := probeRulePrefix + fn
					p = &probe{component: k, function: fn, id: appreach.ComputeFindingID(id, 0, probeRulePrefix)}
					frag := out[k]
					op := CryptoOperation{Function: fn, FindingID: p.id, RuleID: rule, Symbol: fn,
						FilePath: indexes[k].byKey[fn].FilePath, StartLine: indexes[k].byKey[fn].StartLine}
					frag.CryptoOperations = append(append([]CryptoOperation(nil), frag.CryptoOperations...), op)
					if frag.Module == "" {
						frag.Module = appreach.PurlToModule(k.Purl)
					}
					out[k] = frag
					p.served = ServedFindingID(frag.Module, k.Version, op)
					made[id] = p
				}
				if isLenient {
					lenient = append(lenient, p)
				} else {
					exact = append(exact, p)
				}
			}
		}
		if len(exact) > 0 {
			return exact
		}
		for _, p := range lenient {
			p.lenient = true
		}
		return lenient
	}

	for _, c := range conds {
		calls, args := c.leaves()
		for _, symbol := range calls {
			if _, done := plan.calls[symbol]; !done {
				plan.calls[symbol] = resolve(symbol)
			}
		}
		for _, a := range args {
			key := a.key()
			if _, done := plan.args[key]; done {
				continue
			}
			ap := &argProbe{probes: resolve(a.Target)}
			for _, p := range ap.probes {
				ap.calls = append(ap.calls, len(plan.Calls))
				plan.Calls = append(plan.Calls, a.selectorCall(p))
			}
			plan.args[key] = ap
		}
	}
	return plan, out
}

// leaves lists the call_present symbols and arg_value conditions of the tree.
func (c *Condition) leaves() (calls []string, args []*ArgValue) {
	c.walk(func(n *Condition) {
		if n.CallPresent != "" {
			calls = append(calls, n.CallPresent)
		}
		if n.ArgValue != nil {
			args = append(args, n.ArgValue)
		}
	})
	return calls, args
}

type argKey struct {
	target            string
	index             int
	keyword, property string
}

func (a *ArgValue) key() argKey {
	idx := -2
	if a.Index != nil {
		idx = *a.Index
	}
	return argKey{a.Target, idx, a.Keyword, a.Property}
}

// selectorCall asks the stitch for the values callers pass the argument of
// function p: a call whose one argument is, by provenance, that parameter of
// the function, which the stitch follows up through every caller. An argument
// known by name only is a keyword-only parameter (position -1), which no
// positional argument fills.
func (a *ArgValue) selectorCall(p *probe) SelectorCall {
	if a.Property != "" {
		return SelectorCall{Component: p.component, Function: p.function, CollectSites: true}
	}
	index := -1
	if a.Index != nil {
		index = *a.Index
	}
	return SelectorCall{
		Component: p.component,
		Function:  p.function,
		Parameters: []gf.Parameter{{
			ParameterIndex: 0, ArgumentExpression: a.Keyword, VariableName: a.Keyword,
			SourceNodes: []gf.SourceNode{{Type: "PARAMETER", Name: a.Keyword, ParameterIndex: &index}},
		}},
	}
}

// StitchFacts reads the facts of a condition from the closure's stitch.
type StitchFacts struct {
	plan    *ConditionPlan
	closure *appreach.Closure
	outcome *appreach.Outcome

	chains  map[string][]gf.FindingChain // by annotation id
	partial map[string]bool              // by served id: the chain search was capped
	sites   map[argKey][]ConditionSite   // by ArgValue.key: the calls ArgValue read
}

// Facts binds the plan to a run of closure with Calls as its selector calls.
func (p *ConditionPlan) Facts(closure *appreach.Closure, out *appreach.Outcome) *StitchFacts {
	f := &StitchFacts{plan: p, closure: closure, outcome: out, chains: map[string][]gf.FindingChain{}, partial: map[string]bool{},
		sites: map[argKey][]ConditionSite{}}
	for _, c := range out.Result.Chains {
		f.chains[c.FindingID] = append(f.chains[c.FindingID], c)
	}
	for _, g := range out.Callgraph.FindingGraphs {
		if g.Analysis != nil && g.Analysis.CallChains == gf.AnalysisPartial {
			f.partial[g.FindingID] = true
		}
	}
	return f
}

// reach is how the entry-rooted application reaches a probe: met when
// reachable, not met only when the search was complete and found no route,
// undetermined for everything else (ambiguous dispatch, a capped search, a
// component without a graph in the way).
func (f *StitchFacts) reach(p *probe) (Outcome, string) {
	v, ok := f.outcome.Verdicts[p.served]
	switch {
	case ok && v.Reachability == appreach.VerdictReachable:
		return Met, ""
	case ok && v.Reachability == appreach.VerdictUnknown:
		return Undetermined, v.Reason
	case f.closure.ViaMissing[p.component]:
		return Undetermined, appreach.ReasonDependencyWithoutGraph
	case f.partial[p.served]:
		return Undetermined, appreach.ReasonSearchCapped
	}
	return NotMet, ""
}

// CallPresent is met when the entry-rooted application reaches a function
// the symbol names, not met when it reaches none of them and the search was
// complete. A symbol no fragment of the closure declares (a standard library
// function) is met by a call the application makes to it directly, else
// undetermined: the closure holds no graph to say who else calls it.
func (f *StitchFacts) CallPresent(symbol string) (Outcome, string) {
	probes := f.plan.calls[symbol]
	if len(probes) == 0 {
		if f.appCalls(symbol) {
			return Met, "called by the application"
		}
		return Undetermined, "no function of the closure is named " + symbol
	}
	out := NotMet
	detail := ""
	for _, p := range probes {
		switch o, why := f.reach(p); o {
		case Met:
			return Met, p.function
		case Undetermined:
			out, detail = Undetermined, why
		}
	}
	return out, detail
}

// appCalls reports whether a call site of the application targets symbol.
func (f *StitchFacts) appCalls(symbol string) bool {
	want := canonicalName(symbol)
	for _, c := range f.closure.Fragments[f.closure.Root].ExternalCalls {
		if canonicalName(c.TargetSignature) == want || strings.EqualFold(c.Raw, symbol) {
			return true
		}
	}
	return false
}
