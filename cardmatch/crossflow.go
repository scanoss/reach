// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"fmt"
	"path"
	"slices"
	"strings"

	"github.com/scanoss/reach/callgraph/contracts"
	"github.com/scanoss/reach/graphfrag"
)

// Caps of one cross-file flow: function hops, and nodes visited.
const (
	crossFlowMaxHops  = 8
	crossFlowMaxNodes = 10000
)

// FlowStep is one place a cross-file flow passes, source to sink.
type FlowStep struct {
	File   string
	Line   int
	Kind   string // source, truncated, return, call_arg, parameter, sink
	Caller string // the function the step is written in
	Call   string // the sink step's call: its resolved name, else its text
}

// distinctSteps drops a step at the same place and kind as the one before it: nested closures on one line
// (a callback inside a handler) pass that line twice.
func distinctSteps(steps []FlowStep) []FlowStep {
	out := make([]FlowStep, 0, len(steps))
	for _, s := range steps {
		if n := len(out); n > 0 && out[n-1].File == s.File && out[n-1].Line == s.Line && out[n-1].Kind == s.Kind {
			continue
		}
		out = append(out, s)
	}
	return out
}

// crossFlowPath is one flow of a source to a sink. anchor is the outermost
// function on it, where the flow turns from returns to arguments: the flow
// runs when that function does. A truncated flow keeps every cut of the
// trace in cuts; steps is the one reported.
type crossFlowPath struct {
	steps     []FlowStep
	cuts      [][]FlowStep
	truncated bool
	sink      *Site
	anchor    string
}

// crossFlowData is what a cross-file flow reads: each internal call's
// callee, the value flow trees of what each function returns, and the flows
// found, by source and flows_to target.
type crossFlowData struct {
	callee  map[*Site]string
	returns map[string][]*SourceNode
	paths   map[crossFlowKey][]crossFlowPath
	sinks   map[*OMap]*sinkSet // by flows_to target, when its sinks are the same for every source
	// kb is the ecosystem's installed contracts: its returned parameters.
	// tolerant looks contracts up as Python does, by any arity.
	kb       *contracts.KnowledgeBase
	tolerant bool
	// defs is where each function is written: a parameter step's place.
	defs map[string]FlowStep

	// The fragment as the walk reads it, the same for each language: the
	// calls of each function (internal ones included), the calls bound to
	// each (function, local), each function's parameters, and the call a
	// call's text names when none is written where its tree places it.
	js       bool
	byCaller map[string][]*Site
	varSites map[string][]*Site
	params   map[string][]string
	siteFor  func(fn string, n *SourceNode, line int) *Site
	table    *flowThrough

	// Built on the first trace (index): byCaller's calls by where they are
	// written, and those storing an argument into a (function, local).
	at     map[siteAt][]*Site
	stores map[string][]*Site
	// reach: each function with every function it calls (calledFrom).
	reach map[string]map[string]bool
	calls map[string][]string // the functions each function calls
}

// index builds the trace's lookups of byCaller once.
func (d *crossFlowData) index() {
	if d.at != nil {
		return
	}
	d.at, d.stores = map[siteAt][]*Site{}, map[string][]*Site{}
	for fn, sites := range d.byCaller {
		for _, s := range sites {
			k := siteAt{s.File, s.Line, s.Col}
			d.at[k] = append(d.at[k], s)
			if d.table.storesArgs(s) != nil {
				pk := pairKey(fn, receiverName(s))
				d.stores[pk] = append(d.stores[pk], s)
			}
		}
	}
}

type crossFlowKey struct {
	source *Site
	target *OMap
}

// crossFlowMaxPaths caps the flows kept from one source to one sink.
const crossFlowMaxPaths = 16

// flowData is the fragment's cross-file flow data, built on first use: a
// ruleset without cross-file flows never pays for it.
func (fr *Frag) flowData() *crossFlowData {
	if fr.crossFlow == nil && fr.newCrossFlow != nil {
		fr.crossFlow, fr.newCrossFlow = fr.newCrossFlow(), nil
	}
	return fr.crossFlow
}

func newCrossFlowData(frag *FragmentJSON, incoming map[string][]*Site) *crossFlowData {
	d := &crossFlowData{
		table:   pythonFlowThrough(),
		callee:  map[*Site]string{},
		returns: map[string][]*SourceNode{},
		paths:   map[crossFlowKey][]crossFlowPath{},
		sinks:   map[*OMap]*sinkSet{},
		defs:    map[string]FlowStep{},
	}
	for key, sites := range incoming {
		for _, s := range sites {
			d.callee[s] = key
		}
	}
	if kb, err := contracts.ForEcosystem(frag.ScanMetadata.Ecosystem); err == nil && kb != nil && len(kb.Contracts) > 0 {
		d.kb, d.tolerant = kb, frag.ScanMetadata.Ecosystem == ecosystemPython
	}
	for i := range frag.Functions {
		f := &frag.Functions[i]
		if f.FilePath != "" && f.StartLine > 0 {
			d.defs[f.Key] = FlowStep{File: f.FilePath, Line: f.StartLine, Kind: "parameter", Caller: f.Key}
		}
		for _, j := range unshadowed(f.ReturnSources) {
			d.returns[f.Key] = append(d.returns[f.Key], &f.ReturnSources[j])
		}
	}
	return d
}

// linkFlowSources points each argument of the fragment's calls at its
// sources as the call's anchor records them (callgraph.WithFlowReturns),
// and the first one at the call's RECEIVER.
func linkFlowSources(frag *FragmentJSON, fr *Frag) {
	anchors := frag.Anchors
	if anchors == nil && len(frag.CallAnchors) > 0 {
		if err := json.Unmarshal(frag.CallAnchors, &anchors); err != nil {
			return
		}
	}
	exact := map[cAnchorAt]*graphfrag.GraphFragmentCallAnchor{}
	start := map[cAnchorAt]*graphfrag.GraphFragmentCallAnchor{} // nil where two calls start
	for i := range anchors {
		a := &anchors[i]
		if a.ArgumentSources == nil || a.Function < 0 || a.Function >= len(frag.Functions) {
			continue
		}
		k := cAnchorAt{frag.Functions[a.Function].FilePath, a.Line, a.StartCol, a.EndCol}
		if _, ok := exact[k]; !ok {
			exact[k] = a
		}
		k.endCol = 0
		if _, ok := start[k]; ok {
			start[k] = nil
		} else {
			start[k] = a
		}
	}
	if len(exact) == 0 {
		return
	}
	done := map[*Site]bool{}
	link := func(s *Site) {
		if done[s] || len(s.Params) == 0 {
			return
		}
		done[s] = true
		a := exact[cAnchorAt{s.File, s.Line, s.Col, s.EndCol}]
		if a == nil {
			a = start[cAnchorAt{s.File, s.Line, s.Col, 0}]
		}
		if a == nil {
			return
		}
		for _, p := range s.Params {
			if p == nil || p.ParameterIndex < 0 || p.ParameterIndex >= len(a.ArgumentSources) {
				continue
			}
			var args []SourceNode
			nodes := rawSourceNodes(a.ArgumentSources[p.ParameterIndex])
			for _, j := range unshadowed(nodes) {
				if n := nodes[j]; n.Type == srcReceiver {
					if p.ParameterIndex == 0 {
						p.flowRecv = &n
					}
				} else if n.Type != srcLiteral { // read as a value, not followed as a flow
					args = append(args, n)
				}
			}
			switch len(args) {
			case 0:
			case 1:
				p.flow = &args[0]
			default:
				p.flow = &SourceNode{Type: srcExpression, SourceNodes: args}
			}
		}
	}
	for _, s := range fr.Sites {
		link(s)
	}
	for _, sites := range fr.Incoming {
		for _, s := range sites {
			link(s)
		}
	}
}

// unshadowed are the indexes of nodes but a VARIABLE next to the LOCAL of
// the same local, which holds all it does.
func unshadowed(nodes []SourceNode) []int {
	out := make([]int, 0, len(nodes))
	for i := range nodes {
		if nodes[i].Type == srcVariable && slices.ContainsFunc(nodes, func(n SourceNode) bool { return n.Type == srcLocal && n.Name == nodes[i].Name }) {
			continue
		}
		out = append(out, i)
	}
	return out
}

// rawSourceNodes reads the sources of a call anchor as the matcher does.
func rawSourceNodes(raw []graphfrag.GraphFragmentRawSource) []SourceNode {
	if len(raw) == 0 {
		return nil
	}
	out := make([]SourceNode, len(raw))
	for i := range raw {
		r := &raw[i]
		n := SourceNode{Type: r.Type, Name: r.Name, DeclaredType: r.DeclaredType, Value: r.Value, CallTarget: r.CallTarget,
			ReturnValue: r.ReturnValue, MayValues: r.MayValues, MayValuesExhaustive: r.MayValuesExhaustive, SourceNodes: rawSourceNodes(r.SourceNodes)}
		if r.Type == srcParameter {
			idx := r.ParameterIndex
			n.ParameterIndex = &idx
		}
		if r.Location != nil {
			n.Location = &SourceLocation{Line: r.Location.Line, Col: r.Location.Col}
		}
		out[i] = n
	}
	return out
}

// crossFlowsTo is flowsTo across functions and files: some call matching
// `to` in the fragment takes, as argument `arg`, a value that traces back
// to site's result through locals, parameters (at every caller) and the
// values functions return. A call matching `sanitizers` ends the trace.
func (fr *Frag) crossFlowsTo(site *Site, target *OMap, env Env) bool {
	if fr.flowData() == nil {
		return false
	}
	key, to := target.GetOr("arg"), target.GetOr("to")
	sanitizers := fr.flowOf(target).sanitizers
	k := crossFlowKey{site, target}
	if _, done := fr.crossFlow.paths[k]; done {
		return len(fr.crossFlow.paths[k]) > 0
	}
	sanitized := func(s *Site) bool { return sanitizers != nil && fr.anyMatch(sanitizers, s, env) }
	set := fr.crossFlow.sinks[target]
	if set == nil {
		set = &sinkSet{sanitized: sanitized}
		for _, t := range fr.Sites {
			if t.Kind == "internal" || t.Kind == siteRead {
				continue
			}
			if p := t.Params[argIndex(key, t.Arity, t.Positional, fr.Python)]; p != nil && fr.anyMatch(to, t, env) {
				set.sinks = append(set.sinks, flowSink{t: t, arg: p.flow})
			}
		}
		if envFree(to) && envFree(sanitizers) {
			// Neither reads a metavariable: the sinks are the same for every source.
			set.shared = true
			fr.crossFlow.sinks[target] = set
		}
	}
	found := fr.traceSinks(site, set)
	fr.crossFlow.paths[k] = found
	return len(found) > 0
}

// sinkSet are the calls a flows_to target or consumer takes the value at,
// with the calls that end its trace.
type sinkSet struct {
	sinks     []flowSink
	sanitized func(*Site) bool
	shared    bool // kept for every source: worth a free trace per sink
}

// flowSink is one call a cross-file flow may end at, and the argument it
// takes. free is its trace run with no source, once a second source asks
// for it.
type flowSink struct {
	t     *Site
	arg   *SourceNode // the value flow tree of the argument
	asked bool
	free  *freeTrace
}

// freeTrace is a sink's trace with no source: its flows (a cut one at
// most) and the calls it passed where a source would have ended it. A
// source it never passed gets these flows: its own trace walks the same.
type freeTrace struct {
	paths   []crossFlowPath
	reached map[siteAt]bool
}

// siteAt is where a call is written, as the trace tells the source apart.
type siteAt struct {
	file      string
	line, col int
}

// traceSinks are the flows from source to each sink of set but the source itself.
func (fr *Frag) traceSinks(source *Site, set *sinkSet) []crossFlowPath {
	var found []crossFlowPath
	at := siteAt{source.File, source.Line, source.Col}
	for i := range set.sinks {
		k := &set.sinks[i]
		if k.t == source {
			continue
		}
		if k.free == nil && set.shared && k.asked {
			x := &crossFlow{fr: fr, d: fr.crossFlow, onPath: map[pathKey]bool{}, sanitized: set.sanitized, reached: map[siteAt]bool{}}
			k.free = &freeTrace{paths: x.trace(k.t, k.arg), reached: x.reached}
		}
		var paths []crossFlowPath
		if k.free != nil && !k.free.reached[at] {
			paths = k.free.paths
		} else {
			k.asked = true
			x := &crossFlow{fr: fr, d: fr.crossFlow, source: source, onPath: map[pathKey]bool{}, sanitized: set.sanitized}
			paths = x.trace(k.t, k.arg)
		}
		for _, p := range paths {
			if !p.truncated {
				found = append(found, p)
				continue
			}
			// A cut flow counts only while the source is still within reach
			// of one of its cuts: the first such cut is the one reported.
			for _, c := range p.cuts {
				if fr.cutReaches(c, source.Caller) {
					p.steps, p.anchor = c, flowAnchor(c, c[0].Caller)
					found = append(found, p)
					break
				}
			}
		}
	}
	return found
}

// cutReaches reports whether the trace cut at steps[0] could still reach a
// call of function to: in the function it was cut in, or one the value
// returns through on its way to the sink (whose parameters lead back to
// the calls into it), or any function those call, directly or not.
func (fr *Frag) cutReaches(steps []FlowStep, to string) bool {
	for _, st := range steps {
		if (st == steps[0] || st.Kind == "return") && fr.calledFrom(st.Caller)[to] {
			return true
		}
	}
	return false
}

// calledFrom is fn and every function it calls, directly or not.
func (fr *Frag) calledFrom(fn string) map[string]bool {
	d := fr.crossFlow
	if set, ok := d.reach[fn]; ok {
		return set
	}
	if d.reach == nil {
		d.reach, d.calls = map[string]map[string]bool{}, map[string][]string{}
		for key, sites := range fr.Incoming {
			for _, cs := range sites {
				d.calls[cs.Caller] = append(d.calls[cs.Caller], key)
			}
		}
	}
	set := map[string]bool{fn: true}
	for queue := []string{fn}; len(queue) > 0; queue = queue[1:] {
		for _, c := range d.calls[queue[0]] {
			if !set[c] {
				set[c] = true
				queue = append(queue, c)
			}
		}
	}
	d.reach[fn] = set
	return set
}

// envKeys are the call and value pattern keys that read or bind a metavariable.
var envKeys = setOf("var", "bind", "assigned", "bind_method", "when", "flows_to")

// envFree reports whether pattern pat matches a call the same in every
// environment: it neither binds nor reads a metavariable.
func envFree(pat any) bool {
	switch v := pat.(type) {
	case *OMap:
		if v == nil {
			return true
		}
		for i, k := range v.Keys {
			if ks, ok := k.(string); ok && envKeys[ks] || !envFree(v.Vals[i]) {
				return false
			}
		}
	case []any:
		for _, x := range v {
			if !envFree(x) {
				return false
			}
		}
	case string:
		for i := 0; i+1 < len(v); i++ {
			if v[i] == '$' && (isIdentByte(v[i+1]) || v[i+1] == '{') {
				return false
			}
		}
	}
	return true
}

// trace is the flows from x's source to sink t's argument arg, one per
// outermost function. A trace a cap cut before any source is reached is one
// truncated flow with every cut: the sink is reported, not known to be
// reached nor not.
func (x *crossFlow) trace(t *Site, arg *SourceNode) []crossFlowPath {
	x.d.index()
	var found []crossFlowPath
	var cuts [][]FlowStep
	sink := FlowStep{File: t.File, Line: t.Line, Kind: "sink", Caller: t.Caller, Call: stepCall(t)}
	anchors := map[string]bool{}
	var traced flows
	if arg != nil {
		traced = x.value(arg, t.Caller, t, 0, "")
	}
	for _, steps := range traced {
		if steps[0].Kind == "truncated" {
			cuts = append(cuts, append(slices.Clip(steps), sink))
			continue
		}
		steps = append(steps, sink)
		anchor := flowAnchor(steps, x.source.Caller)
		if anchors[anchor] {
			continue
		}
		anchors[anchor] = true
		found = append(found, crossFlowPath{steps: steps, sink: t, anchor: anchor})
	}
	if len(found) == 0 && len(cuts) > 0 {
		// The cut step, not the source, starts it: the same for every source.
		first := cuts[0]
		found = append(found, crossFlowPath{steps: first, cuts: cuts, truncated: true, sink: t, anchor: flowAnchor(first, first[0].Caller)})
	}
	return found
}

// stepCall names call t: its class and method when the call graph resolved
// them, else the callee as written. An unresolved JavaScript call's class
// is its own file's module.
func stepCall(t *Site) string {
	if t.Class != "" && t.Method != "" && t.Resolution != strNameOnly && t.Class != strings.TrimSuffix(t.File, path.Ext(t.File)) {
		return t.Class + "." + t.Method
	}
	return strings.TrimPrefix(t.Raw, "new ")
}

// flowAnchor is the caller of the last return step of steps, or from.
func flowAnchor(steps []FlowStep, from string) string {
	for _, st := range steps {
		if st.Kind == "return" {
			from = st.Caller
		}
	}
	return from
}

// flowKey is the dedup key of a flow finding: truncated flows of one sink are one finding.
func flowKey(p *crossFlowPath) string {
	if p.truncated {
		return "\x00\x00truncated"
	}
	return "\x00" + p.anchor
}

// dropCoveredTruncated drops a truncated flow finding at a sink that a
// complete flow of the same rule reaches.
func dropCoveredTruncated(findings []*Finding) []*Finding {
	type at struct {
		rule, file string
		line, col  int
	}
	complete := map[at]bool{}
	truncated := false
	for _, f := range findings {
		if f.FlowTruncated {
			truncated = true
		} else if len(f.Flow) > 0 {
			complete[at{f.RuleID, f.File, f.Line, f.Col}] = true
		}
	}
	if !truncated {
		return findings
	}
	out := findings[:0]
	for _, f := range findings {
		if !f.FlowTruncated || !complete[at{f.RuleID, f.File, f.Line, f.Col}] {
			out = append(out, f)
		}
	}
	return out
}

func (fr *Frag) anyMatch(pat any, s *Site, env Env) bool {
	if pat == nil {
		return false
	}
	for range mCall(pat, Expr{Site: s, Caller: s.Caller}, env, fr) {
		return true
	}
	return false
}

// crossFlow is one trace from a sink argument back to the source call. Each
// method returns the flows found, every one source first; onPath keeps a
// trace from walking a cycle. calls are the calls the trace entered a
// function from, through its return: a parameter of that function is the
// argument of that call, not of every caller.
type crossFlow struct {
	fr        *Frag
	d         *crossFlowData
	source    *Site
	sanitized func(*Site) bool // a call that ends the trace
	onPath    map[pathKey]bool
	visited   int
	calls     []*Site
	reached   map[siteAt]bool // a trace with no source: the calls a source would have ended it at
}

type flows = [][]FlowStep

func (x *crossFlow) budget(hops int) bool {
	x.visited++
	return x.visited <= crossFlowMaxNodes && hops <= crossFlowMaxHops
}

// cut is the flow of a trace a cap ended at a step in fn: not known to come
// from the source, nor known not to.
func cut(file string, line int, fn string) flows {
	return flows{{{File: file, Line: line, Kind: "truncated", Caller: fn}}}
}

// extend appends step to each flow, keeping complete flows before the
// truncated ones, crossFlowMaxPaths in all.
func extend(in flows, step FlowStep) flows {
	out := make(flows, 0, len(in))
	var cuts flows
	for _, f := range in {
		switch {
		case f[0].Kind == "truncated":
			cuts = append(cuts, f)
		case len(out) < crossFlowMaxPaths:
			out = append(out, append(slices.Clip(f), step))
		}
	}
	for _, f := range cuts {
		if len(out) >= crossFlowMaxPaths {
			break
		}
		out = append(out, append(slices.Clip(f), step))
	}
	return out
}

// pathKey is a local (fn, v) or, ret, the return of fn, traced for dict key k.
type pathKey struct {
	fn, v, k string
	ret      bool
}

// enter marks key as on the current trace; leave unmarks it.
func (x *crossFlow) enter(key pathKey) bool {
	if x.onPath[key] {
		return false
	}
	x.onPath[key] = true
	return true
}

func (x *crossFlow) leave(key pathKey) { delete(x.onPath, key) }

// The walk below follows the sources the parsers record of arguments and
// returns (callgraph.WithFlowReturns, flow_sources.go there) and carries k,
// the dict key wanted of the value it traces: "" for the value itself,
// "sql" for what was stored under "sql".

// Source node kinds besides srcParameter and srcCallResult.
const (
	srcVariable   = "VARIABLE"
	srcField      = "FIELD"
	srcExpression = "EXPRESSION"
	// Only a flow reads these (flowOnly).
	srcCall      = "CALL"
	srcReceiver  = "RECEIVER"
	srcOperation = "OPERATION"
	srcMember    = "MEMBER"
	srcAwait     = "AWAIT"
	srcLocal     = "LOCAL"
	srcFlow      = "FLOW"
	srcLiteral   = "LITERAL"
)

// flowOnly reports whether a source node of kind t is one only a
// cross-file flow reads: a value walk skips it as if it were absent.
func flowOnly(t string) bool {
	switch t {
	case srcCall, srcReceiver, srcOperation, srcMember, srcAwait, srcLocal, srcFlow, srcLiteral:
		return true
	}
	return false
}

// argument: the flows by which argument p of call at, written in fn, comes
// from the source.
func (x *crossFlow) argument(p *Param, fn string, at *Site, hops int, k string) flows {
	if p == nil || p.flow == nil {
		return nil
	}
	return x.value(p.flow, fn, at, hops, k)
}

// value: the flows by which the value tree n, written in fn at call at,
// comes from the source.
func (x *crossFlow) value(n *SourceNode, fn string, at *Site, hops int, k string) flows {
	if n.Type == srcFlow { // a wrapper, not a step: the budget counts its children
		var out flows
		for i := range n.SourceNodes {
			c := &n.SourceNodes[i]
			if c.Type == srcParameter { // a returned parameter is a local: what is stored in it counts too
				c = &SourceNode{Type: srcLocal, Name: c.Name, SourceNodes: []SourceNode{*c}}
			}
			out = append(out, x.value(c, fn, at, hops, k)...)
		}
		return out
	}
	if !x.budget(hops) {
		file, line := x.place(n, at, fn)
		return cut(file, line, fn)
	}
	switch n.Type {
	case srcExpression, srcOperation, srcAwait, srcReceiver:
		var out flows
		for i := range n.SourceNodes {
			c := &n.SourceNodes[i]
			if n.DeclaredType != "dict" {
				out = append(out, x.value(c, fn, at, hops, k)...)
				continue
			}
			// {"sql": q}: each value under its key, "" a splat, "*" any key.
			if next, ok := keyStep(c.Name, k); ok {
				for j := range c.SourceNodes {
					out = append(out, x.value(&c.SourceNodes[j], fn, at, hops, next)...)
				}
			}
		}
		return out
	case srcField, srcMember:
		// r.choices[0].message.content is r, read under the key next to it.
		key := ""
		for (n.Type == srcField || n.Type == srcMember) && len(n.SourceNodes) == 1 {
			key, n = n.Name, &n.SourceNodes[0]
		}
		if key != "" {
			k = key
		}
		if n.Type != srcField && n.Type != srcMember {
			return x.value(n, fn, at, hops, k)
		}
		if n.Name != "" {
			k = n.Name
		}
		var out flows
		for i := range n.SourceNodes {
			out = append(out, x.value(&n.SourceNodes[i], fn, at, hops, k)...)
		}
		return out
	case srcVariable, srcLocal:
		return x.variable(n, fn, at, hops, k)
	case srcParameter:
		idx := 0 // a return source omits index 0
		if n.ParameterIndex != nil {
			idx = *n.ParameterIndex
		}
		return x.parameter(n.Name, idx, fn, hops, k)
	case srcCallResult, srcCall:
		return x.callResult(n, fn, at, hops, k)
	}
	return nil
}

// place is where node n is written: its own line, else call at's, else
// function fn's, in the file of at, else of fn (a tree is of one file).
func (x *crossFlow) place(n *SourceNode, at *Site, fn string) (string, int) {
	file, line := "", 0
	if at != nil {
		file, line = at.File, at.Line
	} else if d, ok := x.d.defs[fn]; ok {
		file, line = d.File, d.Line
	}
	if n != nil && n.Location != nil && n.Location.Line > 0 {
		line = n.Location.Line
	}
	return file, line
}

// scopes are the functions a local read in fn may belong to: fn, and for
// JavaScript the functions it is nested in.
func (x *crossFlow) scopes(fn string) []string {
	if !x.d.js {
		return []string{fn}
	}
	return append([]string{fn}, x.fr.NodeData.enclosingFunctions(fn)...)
}

// variable: the flows by which local n holds the source's result: each
// value bound to it, the calls the call graph binds to it, and the values
// stored in it (cmds.append(out)).
func (x *crossFlow) variable(n *SourceNode, fn string, at *Site, hops int, k string) flows {
	key := pathKey{fn: fn, v: n.Name, k: k}
	if !x.enter(key) {
		return nil
	}
	defer x.leave(key)
	var out flows
	bound := map[[2]int]bool{}
	for _, c := range bindings(n) {
		if (c.Type == srcCallResult || c.Type == srcCall) && c.Location != nil {
			bound[[2]int{c.Location.Line, c.Location.Col}] = true
		}
		out = append(out, x.value(c, fn, at, hops, k)...)
	}
	for _, owner := range x.scopes(fn) {
		pk := pairKey(owner, n.Name)
		for _, s := range x.d.varSites[pk] {
			if !bound[[2]int{s.Line, s.Col}] {
				out = append(out, x.site(s, nil, hops, k)...)
			}
		}
		for _, s := range x.d.stores[pk] {
			for _, p := range x.d.table.storesArgs(s) {
				out = append(out, x.argument(p, owner, s, hops, k)...)
			}
		}
	}
	return out
}

// bindings are the values local n holds: those of its LOCAL, every value
// bound to it, when it has one, else its own.
func bindings(n *SourceNode) []*SourceNode {
	src := n
	for i := range n.SourceNodes {
		if c := &n.SourceNodes[i]; c.Type == srcLocal && c.Name == n.Name {
			src = c
		}
	}
	out := make([]*SourceNode, 0, len(src.SourceNodes))
	for i := range src.SourceNodes {
		out = append(out, &src.SourceNodes[i])
	}
	return out
}

// calleeText is call n's callee as written: its name, else its text without
// the argument list.
func calleeText(n *SourceNode) string {
	if n.Name != "" {
		return n.Name
	}
	text := strings.TrimSpace(n.Value)
	if !strings.HasSuffix(text, ")") {
		return ""
	}
	depth := 0
	for i := len(text) - 1; i >= 0; i-- {
		switch text[i] {
		case ')':
			depth++
		case '(':
			depth--
			if depth == 0 {
				return strings.TrimSpace(text[:i])
			}
		}
	}
	return ""
}

// callResult: the flows by which call n's result comes from the source:
// through the call written where n is, else the call its text names, else
// read from its text (a builtin, a method of a literal).
func (x *crossFlow) callResult(n *SourceNode, fn string, at *Site, hops int, k string) flows {
	file, line := x.place(n, at, fn)
	var sites []*Site
	if n.Location != nil && n.Location.Col > 0 {
		sites = namedSites(x.d.at[siteAt{file, n.Location.Line, n.Location.Col}], n)
	}
	if len(sites) == 0 {
		if s := x.d.siteFor(fn, n, line); s != nil {
			sites = []*Site{s}
		}
	}
	if len(sites) == 0 {
		return x.textCall(n, fn, at, hops)
	}
	var out flows
	for _, s := range sites {
		out = append(out, x.site(s, n, hops, k)...)
	}
	return out
}

// namedSites are the calls of sites, all written at one place, whose
// method is the one call n names: the links of a chain (`a.m().n()`) start
// at one place. All of them when none is.
func namedSites(sites []*Site, n *SourceNode) []*Site {
	if len(sites) < 2 {
		return sites
	}
	callee := calleeText(n)
	method := strings.TrimPrefix(callee[strings.LastIndexByte(callee, '.')+1:], "new ")
	if callee == "" && n.CallTarget != "" {
		// The function a call result names: `pkg.(T).m#2` calls m.
		t := n.CallTarget[strings.LastIndexAny(n.CallTarget, ".)")+1:]
		method, _, _ = strings.Cut(t, "#")
	}
	var out []*Site
	for _, s := range sites {
		if s.Method == method {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return sites
	}
	return out
}

// textCall: the flows of a call the graph keeps no site of, read from its
// tree: a builtin (`str(out)`), a method of a literal (`" ".join(xs)`) or a
// library call carrying its arguments (flows/<language>.yaml).
func (x *crossFlow) textCall(n *SourceNode, fn string, at *Site, hops int) flows {
	callee := strings.TrimPrefix(calleeText(n), "new ")
	var args []*SourceNode
	for i := range n.SourceNodes {
		if c := &n.SourceNodes[i]; c.Type != srcReceiver && !c.ReturnValue {
			args = append(args, c)
		}
	}
	t := x.d.table
	var picked []*SourceNode
	switch dot := strings.LastIndexByte(callee, '.'); {
	case t.builtins[callee]:
		picked = args
	case t.calls[callee] != nil:
		picked = pickNodes(args, t.calls[callee])
	case dot > 0 && t.methods[callee[dot+1:]] != nil:
		picked = pickNodes(args, t.methods[callee[dot+1:]])
	}
	var out flows
	for _, a := range picked {
		out = append(out, x.value(a, fn, at, hops, "")...)
	}
	return out
}

func pickNodes(args []*SourceNode, picks []string) []*SourceNode {
	var out []*SourceNode
	for _, p := range picks {
		if p == "all" {
			return args
		}
		var i int
		if _, err := fmt.Sscan(p, &i); err == nil && i < len(args) {
			out = append(out, args[i])
		}
	}
	return out
}

// site: the flows by which the result of call s, whose tree is n when the
// walk reached it through one, comes from the source.
func (x *crossFlow) site(s *Site, n *SourceNode, hops int, k string) flows {
	if !x.budget(hops) {
		return cut(s.File, s.Line, s.Caller)
	}
	if x.source == nil {
		x.reached[siteAt{s.File, s.Line, s.Col}] = true
	} else if s == x.source || s.File == x.source.File && s.Line == x.source.Line && s.Col == x.source.Col {
		return flows{{{File: x.source.File, Line: x.source.Line, Kind: "source", Caller: x.source.Caller}}}
	}
	if x.sanitized(s) {
		return nil
	}
	if callee, ok := x.d.callee[s]; ok {
		x.calls = append(x.calls, s)
		in := x.returns(callee, hops+1, k)
		x.calls = x.calls[:len(x.calls)-1]
		return extend(in, FlowStep{File: s.File, Line: s.Line, Kind: "return", Caller: s.Caller})
	}
	if n != nil && s.Kind != "internal" {
		// inner(): a closure the graph keeps no declaration of returns what
		// its tree holds.
		var in flows
		for i := range n.SourceNodes {
			if c := &n.SourceNodes[i]; c.ReturnValue {
				in = append(in, x.value(c, s.Caller, s, hops+1, k)...)
			}
		}
		if len(in) > 0 {
			return extend(in, FlowStep{File: s.File, Line: s.Line, Kind: "return", Caller: s.Caller})
		}
	}
	var out flows
	if x.d.js {
		// xs.map(fn), p.then(fn): the result holds what fn returns.
		out = append(out, x.jsCallbackReturns(s, hops, k)...)
	}
	for _, p := range x.d.returnsArgs(s) {
		// json.loads(text), re.findall(p, text): the result carries text.
		out = append(out, x.argument(p, s.Caller, s, hops, "")...)
	}
	if n == nil {
		return out
	}
	// A method of the value (`out.strip()`) returns it, changed; `d.get("k")`
	// reads the value under "k".
	if s.Method == "get" {
		if p := s.Params[0]; p != nil {
			if key, ok := x.stringLiteral(strings.TrimSpace(p.ArgumentExpression)); ok {
				k = key
			}
		}
	}
	for i := range n.SourceNodes {
		if c := &n.SourceNodes[i]; c.Type == srcReceiver {
			out = append(out, x.value(c, s.Caller, s, hops, k)...)
		}
	}
	return out
}

func (x *crossFlow) stringLiteral(text string) (string, bool) {
	if x.d.js {
		return jsStringLiteral(text)
	}
	return pyStringLiteral(text)
}

// parameter: the flows by which parameter name (at idx) of function fn
// holds the source's result: the argument each caller passes, or only the
// call the trace entered fn through by its return.
func (x *crossFlow) parameter(name string, idx int, fn string, hops int, k string) flows {
	if owner, i, ok := x.paramOwner(name, idx, fn); ok {
		fn, idx = owner, i
	} else {
		return nil
	}
	key := pathKey{fn: fn, v: "(" + name, k: k} // apart from the local of the same name, which holds it
	if !x.enter(key) {
		return nil
	}
	defer x.leave(key)
	var out flows
	n := SourceNode{Type: srcParameter, Name: name, ParameterIndex: &idx}
	callers := x.fr.Incoming[fn]
	var entered *Site
	if last := len(x.calls) - 1; last >= 0 && x.d.callee[x.calls[last]] == fn {
		// Entered through the return of this call: leave by its arguments.
		entered, callers = x.calls[last], []*Site{x.calls[last]}
		x.calls = x.calls[:last]
	}
	for _, cs := range callers {
		if x.d.js && cs.Kind == "internal" && len(cs.Params) == 0 {
			// A callback (p.then(fn), xs.forEach(fn), setTimeout(fn, 0, a)).
			out = append(out, x.inParameter(x.jsCallbackParam(cs, fn, idx, hops, k), fn)...)
			continue
		}
		step := FlowStep{File: cs.File, Line: cs.Line, Kind: "call_arg", Caller: cs.Caller}
		if !x.d.js && cs.Kind == "internal" && cs.Raw == "" {
			// A callback reference (pool.submit(fn, x)): fn's arguments
			// follow the function in the registering call.
			if t := callbackArgument(cs, fn, idx); t != nil {
				out = append(out, x.inParameter(extend(x.value(t, cs.Caller, cs, hops+1, k), step), fn)...)
			}
			continue
		}
		if cp := callerArgument(cs, &n); cp != nil {
			out = append(out, x.inParameter(extend(x.argument(cp, cs.Caller, cs, hops+1, k), step), fn)...)
		}
	}
	if entered != nil {
		x.calls = append(x.calls, entered)
	}
	return out
}

// paramOwner is the function a parameter read in fn belongs to and its
// index there: fn, or for JavaScript a function fn is nested in.
func (x *crossFlow) paramOwner(name string, idx int, fn string) (string, int, bool) {
	for _, f := range x.scopes(fn) {
		params := x.d.params[f]
		if idx >= 0 && idx < len(params) && params[idx] == name {
			return f, idx, true
		}
		if i := slices.Index(params, name); i >= 0 {
			return f, i, true
		}
	}
	return "", 0, false
}

// inParameter appends to each flow the step where it enters a parameter of
// fn, when fn's place is known.
func (x *crossFlow) inParameter(in flows, fn string) flows {
	if step, ok := x.d.defs[fn]; ok && len(in) > 0 {
		return extend(in, step)
	}
	return in
}

// returns: the flows by which function fn returns the source's result.
func (x *crossFlow) returns(fn string, hops int, k string) flows {
	key := pathKey{fn: fn, k: k, ret: true}
	if !x.enter(key) {
		return nil
	}
	defer x.leave(key)
	var out flows
	for _, r := range x.d.returns[fn] {
		out = append(out, x.value(r, fn, nil, hops, k)...)
	}
	return out
}

// callbackArgument is the tree of the argument callback reference cs passes
// as parameter idx of fn: the one idx after the function, or item idx of
// the `args=` tuple when the function is given by keyword (target=fn).
func callbackArgument(cs *Site, fn string, idx int) *SourceNode {
	for _, j := range cs.ParamIdx {
		p := cs.Params[j]
		if p == nil || !refersTo(p.ArgumentExpression, fn) {
			continue
		}
		if p.Keyword == "" {
			if q := cs.Params[j+1+idx]; q != nil {
				return q.flow
			}
			return nil
		}
		for _, k := range cs.ParamIdx {
			q := cs.Params[k]
			if q == nil || q.Keyword != "args" || q.flow == nil {
				continue
			}
			text := strings.TrimSpace(q.ArgumentExpression)
			if text != "" && (text[0] == '(' || text[0] == '[') && (q.flow.Type == srcExpression || q.flow.Type == srcOperation) && idx < len(q.flow.SourceNodes) {
				return &q.flow.SourceNodes[idx]
			}
		}
		return nil
	}
	return nil
}

// refersTo reports whether text (`fn`, `mod.fn`, `self.fn`) names function fn.
func refersTo(text, fn string) bool {
	t := strings.TrimPrefix(strings.TrimSpace(text), "self.")
	return t != "" && callbackIdent(t) && (fn == t || strings.HasSuffix(fn, "."+t))
}

func callbackIdent(t string) bool {
	for i := 0; i < len(t); i++ {
		if !isIdentByte(t[i]) && t[i] != '.' {
			return false
		}
	}
	return true
}

// receiverName is the local a method call is made on, "" when it is made
// on another kind of value.
func receiverName(s *Site) string {
	recv := s.ReceiverVar
	if recv == "" && s.Method != "" {
		recv = strings.TrimSuffix(s.Raw, "."+s.Method)
	}
	if recv != "" && strings.IndexFunc(recv, func(r rune) bool { return r > 127 || !isIdentByte(byte(r)) }) < 0 {
		return recv
	}
	return ""
}

// keyStep: whether a value stored under key stored is part of what a trace
// wanting key k follows, and the key it wants of that value. A whole dict
// holds every value stored in it; "*" may be any key.
func keyStep(stored, k string) (string, bool) {
	switch {
	case stored == "":
		return k, true
	case k == "" || stored == k || stored == "*":
		return "", true
	}
	return "", false
}

// flowOf is how flows_to target t follows its value: its flow card's mode,
// else same-function.
func (fr *Frag) flowOf(t *OMap) flowSpec { return fr.flows[t] }

// returnsArgs are the arguments of site s whose value its result carries:
// the language's table, else its contract's returned parameters.
func (d *crossFlowData) returnsArgs(s *Site) []*Param {
	if args := d.table.returnsArgs(s); args != nil {
		return args
	}
	return d.contractArgs(s, contracts.ParameterReturned)
}

// contractArgs are the arguments of external call s that its contract
// declares with role, by position or keyword.
func (d *crossFlowData) contractArgs(s *Site, role string) []*Param {
	if d.kb == nil || s.Kind == "internal" || s.Class == "" || s.Method == "" {
		return nil
	}
	fqn, arity := s.Class+"."+s.Method, s.Arity
	if arity == 0 {
		arity = len(s.ParamIdx)
	}
	ctrs := d.kb.ContractsFor(fqn, arity)
	if d.tolerant {
		ctrs = d.kb.ContractsForTolerant(fqn, arity)
	}
	for i := range ctrs {
		params := ctrs[i].ParametersWithRole(role)
		if len(params) == 0 {
			continue
		}
		var out []*Param
		for _, j := range s.ParamIdx {
			if p := s.Params[j]; p != nil && slices.ContainsFunc(params, func(c contracts.ParameterContract) bool {
				return p.Keyword == "" && c.Index != nil && *c.Index == j || p.Keyword != "" && c.Name == p.Keyword
			}) {
				out = append(out, p)
			}
		}
		return out
	}
	return nil
}

// pyStringLiteral is the text of a one-line, unprefixed or r/u-prefixed
// string literal.
func pyStringLiteral(text string) (string, bool) {
	text = strings.TrimLeft(text, "rRuU")
	if len(text) < 2 || (text[0] != '"' && text[0] != '\'') || text[len(text)-1] != text[0] {
		return "", false
	}
	inner := text[1 : len(text)-1]
	if strings.ContainsAny(inner, "\"'\\\n") {
		return "", false
	}
	return inner, true
}
