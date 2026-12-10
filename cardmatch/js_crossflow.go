// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"
)

// JavaScript and TypeScript cross-file flows: the node fragment's index for
// the trace (crossflow.go) a flow card follows.

// newNodeCrossFlowData indexes a node fragment for the trace: its internal
// calls live only in Incoming, its bound calls in NodeData.vars.
func newNodeCrossFlowData(frag *FragmentJSON, fr *Frag) *crossFlowData {
	linkFlowSources(frag, fr)
	d := newCrossFlowData(frag, fr.Incoming)
	d.js, d.table = true, javascriptFlowThrough()
	d.byCaller, d.varSites, d.params = map[string][]*Site{}, map[string][]*Site{}, map[string][]string{}
	for fn, sites := range fr.ByCaller {
		d.byCaller[fn] = append(d.byCaller[fn], sites...)
	}
	for k, sites := range fr.NodeData.vars {
		d.varSites[k] = append(d.varSites[k], sites...)
	}
	for _, sites := range fr.Incoming {
		for _, s := range sites {
			d.byCaller[s.Caller] = append(d.byCaller[s.Caller], s)
			if s.AssignedVar != "" {
				k := pairKey(s.Caller, s.AssignedVar)
				d.varSites[k] = append(d.varSites[k], s)
			}
		}
	}
	for i := range frag.Functions {
		f := &frag.Functions[i]
		d.params[f.Key] = f.ParameterNames
	}
	d.siteFor = func(fn string, n *SourceNode, line int) *Site {
		head := norm(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(calleeText(n)), "?."), "new "))
		if head == "" {
			return nil
		}
		var best *Site
		bestD := 0
		for _, s := range d.byCaller[fn] {
			if norm(jsCallName(s)) != head && !strings.HasSuffix(head, "."+jsCallName(s)) || jsCallName(s) == "" {
				continue
			}
			dist := s.Line - line
			if dist < 0 {
				dist = -dist
			}
			if best == nil || dist < bestD {
				best, bestD = s, dist
			}
		}
		return best
	}
	return d
}

// jsCallName is the name a call is written with; reach keeps no text for
// an internal node call, only its method.
func jsCallName(s *Site) string {
	if s.Raw == "" && s.Kind == "internal" {
		return s.Method
	}
	return strings.TrimPrefix(s.Raw, "new ")
}

// jsBridges are the calls that pass a callback a value: the receiver's
// (recv: p.then(fn), xs.forEach(fn)) or their own arguments from position
// first on (setTimeout(fn, ms, a)). returns: the call's result is what the
// callback returns.
var jsBridges = map[string]struct {
	recv    bool
	first   int
	returns bool
}{
	"then": {recv: true, returns: true}, "forEach": {recv: true}, "map": {recv: true, returns: true},
	"flatMap": {recv: true, returns: true}, "filter": {recv: true}, "find": {recv: true},
	"some": {recv: true}, "every": {recv: true}, "setTimeout": {first: 2}, "setInterval": {first: 2},
	"setImmediate": {first: 1}, "nextTick": {first: 1},
}

// jsBridgeOf is the bridge call that registers callback fn at cs, the
// internal reference reach records for it.
func (x *crossFlow) jsBridgeOf(cs *Site, fn string) *Site {
	short := fn[strings.LastIndexAny(fn, ".")+1:]
	anonymous := strings.HasPrefix(short, "<anonymous>")
	for _, b := range x.d.byCaller[cs.Caller] {
		if b.Kind == "internal" || b.Line > cs.Line || max(b.EndLine, b.Line) < cs.Line {
			continue
		}
		if _, ok := jsBridges[b.Method]; !ok {
			continue
		}
		for _, i := range b.ParamIdx {
			arg := strings.TrimSpace(b.Params[i].ArgumentExpression)
			name := arg[strings.LastIndexAny(arg, ".")+1:]
			if anonymous && (strings.Contains(arg, "=>") || strings.HasPrefix(arg, "function")) || !anonymous && name == short {
				return b
			}
		}
	}
	return nil
}

// jsCallbackParam is the value parameter idx of callback fn receives from
// the bridge call that registers it at cs.
func (x *crossFlow) jsCallbackParam(cs *Site, fn string, idx, hops int, k string) flows {
	b := x.jsBridgeOf(cs, fn)
	if b == nil {
		return nil
	}
	br := jsBridges[b.Method]
	step := FlowStep{File: b.File, Line: b.Line, Kind: "call_arg", Caller: b.Caller}
	if br.recv {
		// The receiver's tree sits with the first argument's.
		if idx != 0 || len(b.ParamIdx) == 0 || b.Params[b.ParamIdx[0]] == nil || b.Params[b.ParamIdx[0]].flowRecv == nil {
			return nil
		}
		return extend(x.value(b.Params[b.ParamIdx[0]].flowRecv, b.Caller, b, hops+1, k), step)
	}
	return extend(x.argument(b.Params[br.first+idx], b.Caller, b, hops+1, k), step)
}

// jsCallbackReturns is what the callbacks bridge call s registers return,
// when s's result is theirs (xs.map(fn), p.then(fn)).
func (x *crossFlow) jsCallbackReturns(s *Site, hops int, k string) flows {
	if !jsBridges[s.Method].returns || s.Kind == "internal" {
		return nil
	}
	var out flows
	for _, cs := range x.d.byCaller[s.Caller] {
		if cs.Kind != "internal" || len(cs.Params) != 0 || cs.Line < s.Line || cs.Line > max(s.EndLine, s.Line) {
			continue
		}
		if fn := x.d.callee[cs]; fn != "" && x.jsBridgeOf(cs, fn) == s {
			ret := FlowStep{File: s.File, Line: s.Line, Kind: "return", Caller: s.Caller}
			out = append(out, extend(x.returns(fn, hops+1, k), ret)...)
		}
	}
	return out
}

// jsStringLiteral is the text of a one-line string literal without
// substitutions.
func jsStringLiteral(text string) (string, bool) {
	if len(text) < 2 {
		return "", false
	}
	q := text[0]
	if (q != '"' && q != '\'' && q != '`') || text[len(text)-1] != q {
		return "", false
	}
	inner := text[1 : len(text)-1]
	if strings.ContainsAny(inner, "\"'`\\\n") || strings.Contains(inner, "${") {
		return "", false
	}
	return inner, true
}
