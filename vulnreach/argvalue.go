// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"fmt"
	"strings"

	gf "github.com/scanoss/reach/graphfrag"
)

// ArgValue is the outcome of an arg_value condition over what callers of the
// target pass. Each reachable way the argument is filled yields one outcome
// and they are combined as a disjunction (the flaw is there if any reachable
// call passes a vulnerable value):
//
//   - a constant value the stitch traced to a reachable call site: in/not_in
//   - a reachable call that does not pass the argument: if_absent
//   - a reachable call whose value is not a constant: nonconstant
//   - a value only an ambiguous dispatch passes: undetermined
//
// not_met needs evidence for every reachable call and a complete search.
func (f *StitchFacts) ArgValue(a *ArgValue) (Outcome, string) {
	ap := f.plan.args[a.key()]
	if ap == nil || len(ap.probes) == 0 {
		return Undetermined, "no function of the closure is named " + a.Target
	}
	if a.Property != "" {
		return f.propertyValue(a, ap)
	}
	var outcomes []Outcome
	var notes []string
	var sites []ConditionSite
	defer func() { f.sites[a.key()] = sites }()
	complete := true
	note := func(format string, args ...any) { notes = append(notes, fmt.Sprintf(format, args...)) }

	for i, p := range ap.probes {
		selector := f.outcome.Result.SelectorValues()
		var values gf.SelectorValues
		if idx := ap.calls[i]; idx < len(selector) {
			values = selector[idx]
		}
		if values.Truncated {
			complete = false
			note("value search capped")
		}
		for _, v := range values.Variants {
			value := strings.TrimSpace(v.Parameters[v.Index].ResolvedValue)
			switch v.Reachability {
			case gf.ReachabilityReachable:
				o := a.judge(value)
				outcomes = append(outcomes, o)
				note("%s -> %s", value, o)
			case gf.ReachabilityUnknown:
				outcomes = append(outcomes, Undetermined)
				note("%s passed through ambiguous dispatch", value)
			}
		}
		if o, why := f.reach(p); o != Met {
			// Calls into a function the application may not reach decide nothing.
			if o == Undetermined {
				complete = false
				note("reach of %s undetermined: %s", p.function, why)
			}
			continue
		}
		if f.partial[p.served] {
			complete = false
			note("call chains of %s capped", p.function)
		}
		calls := f.callSites(p)
		direct := map[string]bool{}
		for _, c := range calls {
			if arg, status := argumentOf(c.call, a); status == argFound {
				direct[strings.TrimSpace(arg.ResolvedValue)] = true
			}
		}
		for _, c := range calls {
			arg, status := argumentOf(c.call, a)
			site := c.site(p.function)
			if arg != nil {
				site.ArgumentExpression = strings.TrimSpace(arg.ArgumentExpression)
			}
			switch value := ""; {
			case status == argSpread:
				outcomes = append(outcomes, Undetermined)
				note("a call spreads its arguments")
				site.Source, site.Outcome = SiteSpread, Undetermined
			case status == argAbsent:
				outcomes = append(outcomes, a.IfAbsent)
				note("argument absent -> %s", a.IfAbsent)
				site.Source, site.Outcome = SiteAbsent, a.IfAbsent
			case strings.TrimSpace(arg.ResolvedValue) != "":
				// Counted from the selector values above.
				value = strings.TrimSpace(arg.ResolvedValue)
				site.Source, site.Value, site.Outcome = SiteConstant, value, a.judge(value)
			case hasParameterSource(arg) && len(values.Variants) > 0:
				// Its values are the caller-propagated variants: one site
				// per value no call passes directly.
				for _, v := range values.Variants {
					value = strings.TrimSpace(v.Parameters[v.Index].ResolvedValue)
					if direct[value] || v.Reachability == gf.ReachabilityUnreachable {
						continue
					}
					s := site
					s.Source, s.Value, s.Outcome = SiteCaller, value, a.judge(value)
					if v.Reachability != gf.ReachabilityReachable {
						s.Outcome = Undetermined
					}
					sites = append(sites, s)
				}
				continue
			default:
				outcomes = append(outcomes, a.Nonconstant)
				note("a call passes a value that is not a constant -> %s", a.Nonconstant)
				site.Source, site.Outcome = SiteNonconstant, a.Nonconstant
			}
			sites = append(sites, site)
		}
	}
	return fold(outcomes, complete), strings.Join(dedupe(notes), "; ")
}

// fold combines the outcomes of a disjunction: met if any is, else
// undetermined if any is or the evidence is incomplete, else not met when
// there was evidence at all.
func fold(outcomes []Outcome, complete bool) Outcome {
	undetermined := !complete
	met := false
	for _, o := range outcomes {
		switch o {
		case Met:
			met = true
		case Undetermined:
			undetermined = true
		}
	}
	switch {
	case met:
		return Met
	case undetermined || len(outcomes) == 0:
		return Undetermined
	}
	return NotMet
}

// judge is the outcome of one constant value against the condition's lists.
// A value missing from In rules the flaw out only when it is provably not one
// of them, see knownValue; a class of the application or of another library
// may extend a listed one (class MyLoader(yaml.UnsafeLoader)).
func (a *ArgValue) judge(value string) Outcome {
	if matchesAny(value, a.NotIn) {
		return NotMet
	}
	if len(a.In) > 0 {
		switch {
		case matchesAny(value, a.In):
			return Met
		case knownValue(value, a.Target):
			return NotMet
		}
		return Undetermined
	}
	return Met
}

// knownValue reports whether a value that matches no listed one is provably
// none of them: a literal, an enum-style constant (Cipher.ENCRYPT_MODE), or a
// name the target's own package defines (yaml.SafeLoader for yaml.load). A
// bare name or another package's class (app.loaders.MyLoader) may be a
// subclass or an alias of a listed one.
func knownValue(value, target string) bool {
	value = strings.TrimSpace(value)
	if value == "" {
		return false
	}
	switch c := value[0]; {
	case c == '"' || c == '\'' || c == '`' || c == '-' || (c >= '0' && c <= '9'):
		return true
	}
	switch value {
	case "true", "false", "True", "False", "None", "nil", "null":
		return true
	}
	top, _, dotted := strings.Cut(value, ".")
	if !dotted {
		return false
	}
	last := value[strings.LastIndexByte(value, '.')+1:]
	if last != "" && strings.ToUpper(last) == last && strings.ContainsAny(last, "ABCDEFGHIJKLMNOPQRSTUVWXYZ") {
		return true
	}
	return top == targetPackage(target)
}

// targetPackage is the last element of the package a target names: yaml for
// yaml.load, tls for crypto/tls.Dial, javax for javax.crypto.Cipher.init.
func targetPackage(target string) string {
	pkg, _, _ := strings.Cut(target, ".")
	return pkg[strings.LastIndexByte(pkg, '/')+1:]
}

// matchesAny compares a value as the call graph wrote it (quotes and a
// qualifying module included) with a card's list: equal after stripping
// quotes, or one is the dotted suffix of the other (yaml.FullLoader and
// FullLoader).
func matchesAny(value string, list []string) bool {
	value = unquote(value)
	for _, item := range list {
		item = unquote(item)
		if value == item || strings.HasSuffix(value, "."+item) || strings.HasSuffix(item, "."+value) {
			return true
		}
	}
	return false
}

func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// probeCall is a reachable call into a probe and the frame that makes it.
type probeCall struct {
	caller gf.CallFrame
	call   *gf.CallSite
}

func (c probeCall) site(target string) ConditionSite {
	return ConditionSite{Component: c.caller.Component.String(), Function: c.caller.Signature,
		File: c.caller.Function.FilePath, Line: c.call.Line, Target: target}
}

// callSites are the reachable calls into a probe: the last edge of each
// chain the stitch enumerated, once per caller and line.
func (f *StitchFacts) callSites(p *probe) []probeCall {
	var out []probeCall
	seen := map[string]bool{}
	for _, c := range f.chains[p.id] {
		if len(c.Frames) < 2 {
			continue // a lone frame is the finding's own, no route
		}
		last, caller := c.Frames[len(c.Frames)-1], c.Frames[len(c.Frames)-2]
		if last.EntryCall == nil {
			// An edge without its arguments (an older fragment) reads as a
			// call that passes nothing we can see: not a constant.
			out = append(out, probeCall{caller: caller, call: &gf.CallSite{}})
			continue
		}
		key := caller.Component.String() + "|" + caller.Signature + "|" + itoa(last.EntryCall.Line)
		if !seen[key] {
			seen[key] = true
			out = append(out, probeCall{caller: caller, call: last.EntryCall})
		}
	}
	return out
}

func (f *StitchFacts) argSites(a *ArgValue) []ConditionSite {
	return f.sites[a.key()]
}

type argStatus int

const (
	argFound argStatus = iota
	argAbsent
	argSpread
)

// argumentOf finds the argument a call passes for the condition's parameter:
// the keyword argument of that name, else the one at the index. A spread
// (*args, ...) at or before the index means no argument provably fills it.
func argumentOf(call *gf.CallSite, a *ArgValue) (*gf.Parameter, argStatus) {
	if a.Keyword != "" {
		for i := range call.Parameters {
			if call.Parameters[i].Keyword == a.Keyword {
				return &call.Parameters[i], argFound
			}
		}
	}
	if a.Index == nil {
		return nil, argAbsent
	}
	index := *a.Index
	for _, p := range call.Parameters {
		expr := strings.TrimSpace(p.ArgumentExpression)
		if p.ParameterIndex <= index && (strings.HasPrefix(expr, "*") || strings.HasPrefix(expr, "...")) {
			return nil, argSpread
		}
	}
	for i := range call.Parameters {
		if call.Parameters[i].ParameterIndex == index && call.Parameters[i].Keyword == "" {
			return &call.Parameters[i], argFound
		}
	}
	return nil, argAbsent
}

func hasParameterSource(p *gf.Parameter) bool {
	for _, n := range p.SourceNodes {
		if n.Type == "PARAMETER" {
			return true
		}
	}
	return false
}
