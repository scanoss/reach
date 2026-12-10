// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

// Flows: matched after every other card, a flow follows the result of each
// call its from pattern matches, across functions and files (crossflow.go),
// to an argument of the calls its sink pattern matches, and reports each
// sink it reaches.

// flowCard is one flow: the rule it reports, the call pattern its source
// calls match, and its sink: card, a hand card whose match is
// {flows_to: target}.
type flowCard struct {
	rule   string
	from   *OMap
	card   *Card
	target *OMap
	spec   flowSpec // how target follows its value
}

// matchFlows are the findings of flows, each from its sources in the order
// of their calls in the fragment.
func matchFlows(flows []*flowCard, fr *Frag) []*Finding {
	var out []*Finding
	seen := map[string]bool{}
	for _, fc := range flows {
		for _, s := range fc.callSources(fr) {
			out = append(out, fc.callFindings(s, fr, seen)...)
		}
	}
	out = dropCoveredTruncated(out)
	if fr.Node {
		out = dropSubmatches(out)
	}
	return out
}

// callSources are the calls of fr fc's from matches, in fragment order.
func (fc *flowCard) callSources(fr *Frag) []*Site {
	var out []*Site
	for _, s := range fr.Sites {
		if s.Kind == "internal" {
			continue
		}
		for range mCall(fc.from, Expr{Site: s, Caller: s.Caller}, Env{}, fr) {
			out = append(out, s)
			break
		}
	}
	return out
}

// callFindings are fc's findings from source call s: one at each sink a
// flow from s reaches.
func (fc *flowCard) callFindings(s *Site, fr *Frag, seen map[string]bool) []*Finding {
	if !fr.flowsTo(s, fc.target, Env{}) {
		return nil
	}
	var out []*Finding
	paths := fr.crossFlow.paths[crossFlowKey{s, fc.target}]
	for i := range paths {
		if f := fc.callFinding(s, &paths[i], seen); f != nil {
			out = append(out, f)
		}
	}
	return out
}

// callFinding is the finding of flow from source call s, reported at its
// sink; nil when one with its key was already made.
func (fc *flowCard) callFinding(s *Site, flow *crossFlowPath, seen map[string]bool) *Finding {
	c, pos := fc.card, flow.sink
	key := findingKey(c.Rule, pos, nil) + flowKey(flow)
	if seen[key] {
		return nil
	}
	seen[key] = true
	file := c.File
	return &Finding{
		RuleID: c.Rule, File: pos.File, Line: pos.Line, LineOK: pos.LineOK, Col: pos.Col, ColOK: pos.ColOK, Taint: c.Taint,
		How: "card", Resolution: s.Resolution, SiteKind: s.Kind, Callee: calleeOf(s),
		Metadata: fillCard(c.Metadata, Env{}), Approx: append([]string{}, c.Lossy...), Card: &file, Caller: flow.anchor,
		EndCol: pos.EndCol, EndLine: pos.EndLine, Constants: boundConstants(Env{}),
		Flow: distinctSteps(flow.steps), FlowTruncated: flow.truncated,
	}
}
