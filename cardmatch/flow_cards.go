// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

// Flows: matched after every other card, a flow follows the result of each
// call its from pattern matches, across functions and files (crossflow.go),
// to an argument of the calls its sink pattern matches, and reports each
// sink it reaches.

import (
	"fmt"
	"sort"
	"strings"
	"sync/atomic"
)

// flowCard is a loaded flow card: the rule it reports, the rules whose
// findings are its sources or the call pattern its source calls match, and
// its sink: card, a hand card whose match is {flows_to: target}.
type flowCard struct {
	rule    string
	sources map[string]bool
	from    *OMap // the call pattern of from, nil when from selects rules
	card    *Card
	target  *OMap
	spec    flowSpec    // the card's mode and sanitizers for its target
	dropped atomic.Bool // Match could not evaluate it (flowFindings)
}

// FlowSource is the finding a flow starts at: the rule that made it, where,
// the values its card bound and its filled metadata. A call-pattern source
// has no rule, constants or metadata: only where and the values it bound.
type FlowSource struct {
	RuleID    string
	File      string
	Line      int
	Captured  map[string]string
	Constants []string // the captured values read from a constant (Finding.Constants)
	Metadata  *OMap
}

// MetadataFields returns the source's filled rule metadata as a map, empty
// for a call-pattern source.
func (s *FlowSource) MetadataFields() map[string]any {
	if s.Metadata == nil {
		return map[string]any{}
	}
	return metadataFields(s.Metadata)
}

// flowSource is the record of source finding src.
func flowSource(src *Finding) *FlowSource {
	return &FlowSource{
		RuleID: src.RuleID, File: src.File, Line: src.Line, Captured: src.captured, Constants: src.Constants, Metadata: src.Metadata,
	}
}

// withSource records src on each finding of a flow that is not truncated.
func withSource(found []*Finding, src *Finding) []*Finding {
	for _, f := range found {
		if !f.FlowTruncated {
			f.Source = flowSource(src)
		}
	}
	return found
}

// matchFlows is the second phase of a ruleset with flow cards: the findings
// of each flow card from the call findings of its selected rules (found), or
// from the calls its call-pattern from matches.
// Sources are taken in the order of their calls in the fragment, one
// finding per call: the first a selected rule made there.
func (s *settings) matchFlows(flows []*flowCard, fr *Frag, found []*Finding) []*Finding {
	order := make(map[*Site]int, len(fr.Sites))
	for i, s := range fr.Sites {
		order[s] = i
	}
	if fr.Node {
		for j, o := range fr.NodeData.objects {
			order[o] = len(fr.Sites) + j
		}
	}
	var out []*Finding
	seen := map[string]bool{}
	for _, fc := range flows {
		out = append(out, s.flowFindings(fc, fr, found, order, seen)...)
	}
	out = dropCoveredTruncated(out)
	if fr.Node {
		out = dropSubmatches(out)
	}
	return out
}

// flowFindings are flow card fc's findings. A card that cannot be evaluated
// is dropped and recorded as skipped (Assets.Skipped): the scan goes on.
func (s *settings) flowFindings(fc *flowCard, fr *Frag, found []*Finding, order map[*Site]int, seen map[string]bool) (out []*Finding) {
	if fc.dropped.Load() {
		return nil
	}
	defer func() {
		if r := recover(); r != nil {
			out = nil
			if !fc.dropped.Swap(true) {
				s.skipMu.Lock()
				s.skipped = append(s.skipped, SkippedCard{File: fc.card.File, Rule: fc.rule, Reason: fmt.Sprintf("flow card %s cannot be evaluated: %v", fc.rule, r)})
				s.skipMu.Unlock()
			}
		}
	}()
	var sources []*Finding
	if fc.from != nil {
		sources = fc.callSources(fr)
	} else {
		sources = fc.sourceFindings(found, order)
	}
	for _, src := range sources {
		out = append(out, withSource(fc.callFindings(src, fr, seen), src)...)
	}
	return out
}

// sourceFindings are the findings of found that fc's selected rules made at
// a call, one per call, in the order of the calls.
func (fc *flowCard) sourceFindings(found []*Finding, order map[*Site]int) []*Finding {
	var out []*Finding
	at := map[*Site]bool{}
	for _, f := range found {
		if f.site != nil && fc.sources[f.RuleID] && !at[f.site] {
			at[f.site] = true
			out = append(out, f)
		}
	}
	pos := func(s *Site) int {
		if i, ok := order[s]; ok {
			return i
		}
		return len(order)
	}
	sort.SliceStable(out, func(i, j int) bool { return pos(out[i].site) < pos(out[j].site) })
	return out
}

// callSources are the calls of fr a call-pattern from matches, in fragment
// order, each as a finding of no rule: its call, where, and the values the
// pattern bound.
func (fc *flowCard) callSources(fr *Frag) []*Finding {
	var out []*Finding
	for _, s := range fr.Sites {
		if s.Kind == "internal" {
			continue
		}
		for env := range mCall(fc.from, Expr{Site: s, Caller: s.Caller}, Env{}, fr) {
			out = append(out, &Finding{File: s.File, Line: s.Line, site: s, captured: capturedValues(env)})
			break
		}
	}
	return out
}

// callFindings are the findings of a call-sink flow from source src: at
// each sink a cross-file flow reaches, or at the source call.
func (fc *flowCard) callFindings(src *Finding, fr *Frag, seen map[string]bool) []*Finding {
	s := src.site
	if !fr.flowsTo(s, fc.target, Env{}) {
		return nil
	}
	env := Env(src.captured)
	if !fc.spec.crossFile {
		if f := fc.callFinding(s, s, env, nil, seen); f != nil {
			return []*Finding{f}
		}
		return nil
	}
	var out []*Finding
	paths := fr.crossFlow.paths[crossFlowKey{s, fc.target}]
	for i := range paths {
		if f := fc.callFinding(s, paths[i].sink, env, &paths[i], seen); f != nil {
			out = append(out, f)
		}
	}
	return out
}

// callFinding is the finding of a call-sink flow from source call s reported
// at pos, nil when one with its key was already made.
func (fc *flowCard) callFinding(s, pos *Site, env Env, flow *crossFlowPath, seen map[string]bool) *Finding {
	c := fc.card
	key := findingKey(c.Rule, pos, nil)
	if flow != nil {
		key += flowKey(flow)
	}
	if seen[key] {
		return nil
	}
	seen[key] = true
	file := c.File
	f := &Finding{
		RuleID: c.Rule, File: pos.File, Line: pos.Line, LineOK: pos.LineOK, Col: pos.Col, ColOK: pos.ColOK, Taint: c.Taint,
		How: "card", Resolution: s.Resolution, SiteKind: s.Kind, Callee: calleeOf(s),
		Metadata: fillCard(c.Metadata, env), Approx: append([]string{}, c.Lossy...), Card: &file, Caller: s.Caller,
		EndCol: pos.EndCol, EndLine: pos.EndLine, Constants: boundConstants(Env{}),
	}
	if flow != nil {
		f.Flow, f.FlowTruncated, f.Caller = distinctSteps(flow.steps), flow.truncated, flow.anchor
	}
	return f
}

// capturedValues are the values a card's environment bound, by name, without
// the matcher's own keys.
func capturedValues(env Env) map[string]string {
	out := make(map[string]string, len(env))
	for k, v := range env {
		if !strings.HasPrefix(k, "__") {
			out[k] = v
		}
	}
	return out
}
