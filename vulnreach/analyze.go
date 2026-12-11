// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

// Verdict is the answer for one advisory of one dependency.
type Verdict string

// Verdicts.
//
// Fail-closed: only an exhaustive, unambiguous search with every target found
// as the card names it may end as Unreachable. Whatever stands in the way of
// that (a partial card, a name-level match, a dependency without a graph,
// ambiguous dispatch, a capped search) is Unknown.
const (
	// Reachable: a call chain from an entry point reaches a target and the
	// card's conditions hold, or it has none.
	Reachable Verdict = "reachable"
	// Conditional: a chain reaches a target but a condition could not be
	// decided, for example an argument that is not a constant.
	// A chain whose conditions are decided not met is Conditional too
	// (ReasonConditionsNotMet): a condition the analysis reads wrong, or one
	// the card states too narrowly, must never clear an advisory.
	Conditional Verdict = "conditional"
	// Unreachable: no chain reaches any target, every target is in the graph
	// as the card names it, and nothing was suppressed or ambiguous.
	Unreachable Verdict = "unreachable"
	// Unknown: the analysis could not decide.
	Unknown Verdict = "unknown"
	// NotAnalyzed: the advisory is known to affect the dependency but no
	// card covers it (ReasonNoCard), or its card records that the fix has no
	// function-level sink (ReasonNoSink).
	NotAnalyzed Verdict = "not_analyzed"
)

// Reasons a verdict carries, besides appreach's (ambiguous_dispatch,
// search_capped, dependency_without_graph, ...).
const (
	ReasonNoCard                  = "no_card"
	ReasonNoSink                  = "no_sink"
	ReasonConditionsNotMet        = "conditions_not_met"
	ReasonConditionsNotMetPartial = "conditions_not_met_partial_card"
	ReasonPartialCard             = "partial_card"
	// ReasonDependencyNotEntered is an unreachable verdict that holds although
	// the card is partial or some targets are missing from the graph: no code
	// of the closure calls into the dependency at all, so none of its code
	// runs, wherever the flaw sits in it.
	ReasonDependencyNotEntered    = "dependency_not_entered"
	ReasonUnresolvedTargets       = "unresolved_targets"
	ReasonNoTargetResolved        = "no_target_resolved"
	ReasonLenientTargetResolution = "lenient_target_resolution"
	ReasonAffectedRangeUnknown    = "affected_range_unknown"
	ReasonDependencyWithoutGraph  = appreach.ReasonDependencyWithoutGraph
	reasonDefaultMaxChains        = 5
)

// DefaultMaxChains is how many call chains an advisory keeps.
const DefaultMaxChains = reasonDefaultMaxChains

// Input is an application, its pinned dependency closure and the cards to
// answer with.
type Input struct {
	// Dependencies is the pinned closure (see appreach.ParseDependencies for
	// what is accepted); at least one is direct.
	Dependencies []appreach.Dependency
	// Edges are the dependency edges among the pinned components, for a
	// closure whose Dependencies carry no Requires.
	Edges map[ComponentKey][]ComponentKey
	// Fragments are the pinned dependencies that have a graph, keyed as
	// appreach.Pins.Keys names them (canonical purl, pinned version). A
	// dependency without an entry has no graph.
	Fragments map[ComponentKey]Fragment
	// CallSites is the application's graph-fragment document; only its calls
	// into dependencies are read (appreach.ApplicationFragment).
	CallSites *gf.GraphFragmentExport
	// Cards answer for the advisories they cover.
	Cards *CardSet
	// UpstreamPaths maps, per component, a fragment file path to the path of
	// the same file in the component's upstream repository (a SCANOSS file
	// match's OssFilePath). C and C++ targets name upstream files; a file
	// without an entry matches them by path suffix. Optional.
	UpstreamPaths map[ComponentKey]map[string]string
	// NativeMacros are the function-like macros of the C and C++ sources
	// (the application's and the components'), by name, each with the
	// identifiers its body calls (cpreproc.FunctionMacros). A call through
	// one links to those identifiers. Optional.
	NativeMacros map[string][]string
	// KnownAdvisories are advisory ids (or aliases) the caller knows affect a
	// dependency, for example from the vulnerabilities API. One without a
	// card is reported NotAnalyzed.
	KnownAdvisories map[ComponentKey][]string
	// MaxChains caps the call chains kept per advisory; zero is DefaultMaxChains.
	MaxChains int
	// Limits bound the closure; zero is appreach.DefaultLimits.
	Limits appreach.Limits
}

// Frame is one function of a call chain.
type Frame struct {
	// Component is the purl@version holding the function; the application's
	// own functions carry the root's purl.
	Component string `json:"component"`
	Function  string `json:"function"`
	Name      string `json:"name,omitempty"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	// Resolution says how the call into this frame was resolved when it is
	// not exact (the crypto chains' entry_resolution), and EntryDeclaredType
	// the static type that dispatch was resolved over.
	Resolution        string `json:"resolution,omitempty"`
	EntryDeclaredType string `json:"entry_declared_type,omitempty"`

	// The call that leaves this frame, into the next frame of the chain; all
	// absent on the last frame and when the graph kept no call site.
	// CallSiteLine is its line in File. Parameters are its arguments, and
	// ArgumentExpression and ResolvedValue the first argument that has an
	// expression and that argument's constant value, as the crypto chains
	// carry them.
	CallSiteLine       int                  `json:"call_site_line,omitempty"`
	ArgumentExpression string               `json:"argument_expression,omitempty"`
	ResolvedValue      string               `json:"resolved_value,omitempty"`
	Parameters         []gf.ExportParameter `json:"parameters,omitempty"`
	// Conditions are the card conditions judged on that call: the value it
	// passes and what the condition made of it.
	Conditions []FrameCondition `json:"conditions,omitempty"`

	// Excerpt is the source around CallSiteLine (around Line on the last
	// frame), or ExcerptUnavailable why there is none (graphfrag
	// ExcerptNoSource, ExcerptUnreadable, ExcerptOutOfRange). Both are set by
	// AttachExcerpts, where the sources are; Analyze leaves them empty.
	Excerpt            *gf.ExportExcerpt `json:"excerpt,omitempty"`
	ExcerptUnavailable string            `json:"excerpt_unavailable,omitempty"`
}

// Chain is a call chain from an entry point of the application to a target.
type Chain struct {
	// Target is the function key the chain ends in.
	Target string `json:"target"`
	Role   string `json:"role"`
	// RootKind says what the first frame is: graphfrag RootKindMain,
	// RootKindFrameworkEntry or RootKindNoCallers; empty when the
	// application's graph recorded no entry kinds.
	RootKind string  `json:"root_kind,omitempty"`
	Frames   []Frame `json:"frames"`
}

// TargetStatus is what became of one card target in the dependency's graph.
type TargetStatus struct {
	Function string `json:"function"`
	Role     string `json:"role"`
	// Resolved lists the graph functions the target resolved to; empty when
	// the graph has none.
	Resolved []string `json:"resolved,omitempty"`
	// Lenient says the match ignored arity or receiver parentheses.
	Lenient bool `json:"lenient,omitempty"`
	// Verdict is the stitch's reachability of the target (reachable,
	// unreachable or unknown), empty when unresolved.
	Reachability string `json:"reachability,omitempty"`
}

// AdvisoryVerdict is the answer for one advisory of one dependency.
type AdvisoryVerdict struct {
	Purl     string   `json:"purl"`
	Version  string   `json:"version"`
	Direct   bool     `json:"direct"`
	Advisory string   `json:"advisory"`
	Aliases  []string `json:"aliases,omitempty"`
	Severity string   `json:"severity,omitempty"`
	Verdict  Verdict  `json:"verdict"`
	Reason   string   `json:"reason,omitempty"`
	// Partial says the card, or its targets in this version's graph, are
	// incomplete.
	Partial bool           `json:"partial,omitempty"`
	Targets []TargetStatus `json:"targets,omitempty"`
	// Conditions is the card's condition tree outcome and each leaf's, set
	// when a chain exists and the card has conditions.
	Conditions        []ConditionResult `json:"conditions,omitempty"`
	ConditionsOutcome Outcome           `json:"conditions_outcome,omitempty"`
	// CallChains are the shortest chains, at most Input.MaxChains.
	CallChains []Chain `json:"call_chains,omitempty"`
}

// NotAffectedVersion is an advisory with a card whose ranges exclude the
// version of the dependency: it is no finding, and is listed apart from the
// verdicts.
type NotAffectedVersion struct {
	Purl     string   `json:"purl"`
	Version  string   `json:"version"`
	Advisory string   `json:"advisory"`
	Aliases  []string `json:"aliases,omitempty"`
}

// Summary counts verdicts.
type Summary map[Verdict]int

// Report is the answer for a closure.
type Report struct {
	// Verdicts are in closure order, then advisory id.
	Verdicts           []AdvisoryVerdict    `json:"verdicts"`
	NotAffectedVersion []NotAffectedVersion `json:"not_affected_version,omitempty"`
	Summary            Summary              `json:"summary"`
}

// ErrInvalidInput is wrapped by every rejection of an Input.
var ErrInvalidInput = errors.New("invalid vulnreach input")

// analysis is a card that goes to the stitch for one dependency.
type analysis struct {
	key      ComponentKey
	dep      appreach.Dependency
	card     *Card
	rangeOK  bool // false: the ranges could not decide (Unknown)
	annotate *Annotated
}

// Analyze answers, for every advisory with a card that affects a dependency
// of the closure, whether the application reaches it. It stitches the closure
// once, with the cards' targets and the functions their conditions name
// annotated, so the cost does not grow with the number of advisories.
func Analyze(ctx context.Context, in Input) (*Report, error) {
	if in.CallSites == nil {
		return nil, fmt.Errorf("%w: call sites are required", ErrInvalidInput)
	}
	if in.Cards == nil {
		in.Cards = &CardSet{}
	}
	limits := in.Limits
	if limits == (appreach.Limits{}) {
		limits = appreach.DefaultLimits
	}
	pins, err := appreach.ParseDependencies(in.Dependencies, limits)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidInput, err)
	}
	maxChains := in.MaxChains
	if maxChains <= 0 {
		maxChains = DefaultMaxChains
	}

	report := &Report{Summary: Summary{}}
	byPurl := cardsByPurl(in.Cards)

	// Decide, per dependency, which cards are in range and annotate the
	// library fragments with their targets.
	fragments := make(map[ComponentKey]Fragment, len(in.Fragments))
	var work []*analysis
	var missingGraph []*analysis
	for _, key := range pins.Keys() {
		dep := pins.Dep[key.Purl]
		eco := ecosystemOf(key.Purl)
		inRange, unknown, out := CardsAffecting(byPurl[key.Purl], eco, key.Version)
		for _, c := range out {
			report.NotAffectedVersion = append(report.NotAffectedVersion, NotAffectedVersion{Purl: key.Purl, Version: key.Version, Advisory: c.Advisory, Aliases: c.Aliases})
		}
		covered := map[string]bool{}
		var cards []*analysis
		for _, c := range inRange {
			cards = append(cards, &analysis{key: key, dep: dep, card: c, rangeOK: true})
		}
		for _, c := range unknown {
			cards = append(cards, &analysis{key: key, dep: dep, card: c})
		}
		for _, c := range append(append(append([]*Card{}, inRange...), unknown...), out...) {
			covered[c.Advisory] = true
			for _, alias := range c.Aliases {
				covered[alias] = true
			}
		}
		for _, id := range in.KnownAdvisories[key] {
			if !covered[id] {
				report.add(AdvisoryVerdict{Purl: key.Purl, Version: key.Version, Direct: dep.Direct, Advisory: id, Verdict: NotAnalyzed, Reason: ReasonNoCard})
			}
		}
		// An advisory analysed as having no function-level sink: nothing to
		// look for in the graph.
		withSink := cards[:0]
		for _, a := range cards {
			if a.card.Provenance.NoSink == "" {
				withSink = append(withSink, a)
				continue
			}
			report.add(AdvisoryVerdict{
				Purl: key.Purl, Version: key.Version, Direct: dep.Direct, Advisory: a.card.Advisory, Aliases: a.card.Aliases,
				Severity: a.card.Severity, Verdict: NotAnalyzed, Reason: ReasonNoSink,
			})
		}
		cards = withSink
		if len(cards) == 0 {
			continue
		}
		frag, hasGraph := in.Fragments[key]
		if !hasGraph {
			missingGraph = append(missingGraph, cards...)
			continue
		}
		list := make([]*Card, len(cards))
		for i, a := range cards {
			list[i] = a.card
		}
		annotated := AnnotatePaths(frag, list, in.UpstreamPaths[key])
		fragments[key] = annotated.Fragment
		for _, a := range cards {
			a.annotate = &annotated
			work = append(work, a)
		}
	}
	// Dependencies with no cards still take part in the stitch: the
	// application reaches targets through them.
	for _, k := range pins.Keys() {
		if f, ok := in.Fragments[k]; ok {
			if _, done := fragments[k]; !done {
				fragments[k] = f
			}
		}
	}

	for _, a := range missingGraph {
		report.add(AdvisoryVerdict{
			Purl: a.key.Purl, Version: a.key.Version, Direct: a.dep.Direct, Advisory: a.card.Advisory, Aliases: a.card.Aliases,
			Severity: a.card.Severity, Verdict: Unknown, Reason: ReasonDependencyWithoutGraph, Partial: a.card.Provenance.Partial,
		})
	}

	if len(work) > 0 {
		if err := report.analyze(ctx, in, pins, fragments, work, maxChains); err != nil {
			return nil, err
		}
	}
	report.sort(pins)
	return report, nil
}

func (r *Report) add(v AdvisoryVerdict) {
	r.Verdicts = append(r.Verdicts, v)
	r.Summary[v.Verdict]++
}

// sort orders verdicts by closure position, then advisory id.
func (r *Report) sort(pins appreach.Pins) {
	position := map[string]int{}
	for i, p := range pins.Order {
		position[p] = i
	}
	sort.SliceStable(r.Verdicts, func(i, j int) bool {
		a, b := r.Verdicts[i], r.Verdicts[j]
		if position[a.Purl] != position[b.Purl] {
			return position[a.Purl] < position[b.Purl]
		}
		return a.Advisory < b.Advisory
	})
	sort.SliceStable(r.NotAffectedVersion, func(i, j int) bool {
		a, b := r.NotAffectedVersion[i], r.NotAffectedVersion[j]
		if position[a.Purl] != position[b.Purl] {
			return position[a.Purl] < position[b.Purl]
		}
		return a.Advisory < b.Advisory
	})
}

// analyze stitches the closure and decides each card of work.
func (r *Report) analyze(ctx context.Context, in Input, pins appreach.Pins, fragments map[ComponentKey]Fragment, work []*analysis, maxChains int) error {
	var conds []*Condition
	for _, a := range work {
		if a.card.Conditions != nil {
			conds = append(conds, a.card.Conditions)
		}
	}
	plan, probed := PlanConditions(fragments, conds)

	edges, fromRequest := pins.RequestEdges()
	if !fromRequest {
		edges = in.Edges
	}
	closure := appreach.NewClosure(appreach.Input{
		Keys: pins.Keys(), Direct: pins.Direct(), Edges: edges, Fragments: probed, CallSites: in.CallSites,
	})
	out, err := closure.Run(ctx, appreach.RunConfig{
		SelectorCalls: plan.Calls, EnteredComponents: true,
		NativeLink: true, NativeMacros: in.NativeMacros,
		ActivatedEntries: catalogActivatedEntries(),
	})
	if err != nil {
		return err
	}
	notEntered := notEnteredDependencies(in, pins, out)
	facts := plan.Facts(closure, out)
	chains := chainsByID(out)
	uncalled := uncalledCode(in.CallSites)
	for _, a := range work {
		r.add(decide(a, closure, out, facts, chains, uncalled, notEntered, maxChains))
	}
	return nil
}

func chainsByID(out *appreach.Outcome) map[string][]gf.FindingChain {
	m := map[string][]gf.FindingChain{}
	for _, c := range out.Result.Chains {
		m[c.FindingID] = append(m[c.FindingID], c)
	}
	return m
}

// decide applies the verdict rules to one card.
func decide(a *analysis, closure *appreach.Closure, out *appreach.Outcome, facts *StitchFacts, chains map[string][]gf.FindingChain, uncalled map[string]bool, notEntered map[ComponentKey]bool, maxChains int) AdvisoryVerdict {
	card := a.card
	v := AdvisoryVerdict{
		Purl: a.key.Purl, Version: a.key.Version, Direct: a.dep.Direct, Advisory: card.Advisory, Aliases: card.Aliases,
	}
	// The generator marks a card partial when it could not place some targets on
	// the graph it validated against (another version, often a thinner one). When
	// every target resolves on this version's graph, that mark says nothing about
	// this version. A card marked partial for any other reason (by hand, or with
	// no target left unplaced) stays partial.
	cardPartial := card.Provenance.Partial && (!placedLater(card) || hasUnresolved(a))
	v.Severity, v.Partial = card.Severity, cardPartial || hasUnresolved(a)
	frag := closure.Fragments[a.key]
	statuses := map[string]*TargetStatus{}
	for _, t := range card.Targets {
		s := &TargetStatus{Function: t.Function, Role: t.Role}
		statuses[t.Function] = s
	}
	lenient := false
	reach, reason := appreach.VerdictUnreachable, ""
	var found []Chain
	var reachedChains [][]gf.FindingChain
	capped := false
	for _, rt := range a.annotate.Resolved {
		if rt.Card != card {
			continue
		}
		s := statuses[rt.Target.Function]
		s.Resolved = append(s.Resolved, rt.Function)
		s.Lenient = s.Lenient || rt.Lenient
		lenient = lenient || rt.Lenient
		op := operationFor(frag, rt)
		served := ServedFindingID(frag.Module, a.key.Version, op)
		verdict, ok := out.Verdicts[served]
		if !ok {
			verdict = appreach.Verdict{Reachability: appreach.VerdictUnreachable}
		}
		if verdict.Reachability == appreach.VerdictUnreachable && closure.ViaMissingOnly[a.key] {
			verdict = appreach.Verdict{Reachability: appreach.VerdictUnknown, Reason: appreach.ReasonDependencyWithoutGraph}
		}
		if s.Reachability == "" || rank(verdict.Reachability) > rank(s.Reachability) {
			s.Reachability = verdict.Reachability
		}
		switch verdict.Reachability {
		case appreach.VerdictReachable:
			reach = appreach.VerdictReachable
			found = append(found, renderChains(out.Result, chains[rt.FindingID], rt)...)
			reachedChains = append(reachedChains, chains[rt.FindingID])
			capped = capped || facts.partial[served]
		case appreach.VerdictUnknown:
			if reach != appreach.VerdictReachable {
				reach, reason = appreach.VerdictUnknown, firstNonEmpty(reason, verdict.Reason)
			}
		}
	}
	for _, t := range card.Targets {
		v.Targets = append(v.Targets, *statuses[t.Function])
	}
	v.CallChains = shortest(found, maxChains)

	// What stands between "no chain" and "unreachable".
	caveat := ""
	switch {
	case cardPartial:
		caveat = ReasonPartialCard
	case hasUnresolved(a):
		caveat = ReasonUnresolvedTargets
	case len(resolvedOf(a)) == 0:
		caveat = ReasonNoTargetResolved
	case lenient:
		caveat = ReasonLenientTargetResolution
	case !a.rangeOK:
		caveat = ReasonAffectedRangeUnknown
	}

	switch reach {
	case appreach.VerdictReachable:
		o, results := card.Conditions.Evaluate(facts)
		v.Conditions = results
		attachConditions(v.CallChains, results)
		if card.Conditions != nil {
			v.ConditionsOutcome = o
		}
		switch {
		case o != NotMet && onlyFromUncalled(uncalled, closure.Root, reachedChains, capped):
			// Conditions that rule the flaw out decide first: they hold for
			// every route, uncalled or not.
			v.Verdict, v.Reason = Unknown, ReasonOnlyFromUncalledCode
		case o == Met:
			v.Verdict = Reachable
		case o == Undetermined:
			v.Verdict = Conditional
		case caveat != "":
			v.Verdict, v.Reason = Conditional, ReasonConditionsNotMetPartial
		default:
			v.Verdict, v.Reason = Conditional, ReasonConditionsNotMet
		}
	case appreach.VerdictUnknown:
		v.Verdict, v.Reason = Unknown, reason
	default:
		switch {
		case caveat == "":
			v.Verdict = Unreachable
		case notEntered[a.key]:
			v.Verdict, v.Reason = Unreachable, ReasonDependencyNotEntered
		default:
			v.Verdict, v.Reason = Unknown, caveat
		}
	}
	return v
}

// notEnteredDependencies returns the closure's dependencies no code of the
// closure calls into (graphfrag Result.Entered). Nil unless the application's
// call sites are known and every component of the closure has a graph: a
// component without one could call anything.
func notEnteredDependencies(in Input, pins appreach.Pins, out *appreach.Outcome) map[ComponentKey]bool {
	if in.CallSites == nil {
		return nil
	}
	keys := pins.Keys()
	for _, k := range keys {
		if _, ok := in.Fragments[k]; !ok {
			return nil
		}
	}
	notEntered := map[ComponentKey]bool{}
	for _, k := range keys {
		if !out.Result.Entered(k) {
			notEntered[k] = true
		}
	}
	return notEntered
}

// placedLater reports whether the card's partial mark comes from targets the
// generator left unresolved.
func placedLater(c *Card) bool {
	for _, t := range c.Targets {
		if t.Unresolved {
			return true
		}
	}
	return false
}

func hasUnresolved(a *analysis) bool {
	for _, u := range a.annotate.Unresolved {
		if u.Card == a.card {
			return true
		}
	}
	return false
}

func resolvedOf(a *analysis) []ResolvedTarget {
	var out []ResolvedTarget
	for _, r := range a.annotate.Resolved {
		if r.Card == a.card {
			out = append(out, r)
		}
	}
	return out
}

// operationFor is the annotation Annotate made for a resolved target.
func operationFor(frag Fragment, rt ResolvedTarget) CryptoOperation {
	for _, op := range frag.CryptoOperations {
		if op.FindingID == rt.FindingID {
			return op
		}
	}
	return CryptoOperation{}
}

func rank(reachability string) int {
	switch reachability {
	case appreach.VerdictReachable:
		return 2
	case appreach.VerdictUnknown:
		return 1
	}
	return 0
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// renderChains turns the stitch's chains to a target into reportable ones,
// leaving out the lone frame the stitch lists for a finding with no route.
func renderChains(result *gf.Result, chains []gf.FindingChain, rt ResolvedTarget) []Chain {
	var out []Chain
	for _, c := range chains {
		if len(c.Frames) < 2 {
			continue
		}
		chain := Chain{Target: rt.Function, Role: rt.Target.Role, RootKind: result.RootKind(c), Frames: make([]Frame, len(c.Frames))}
		for i, f := range c.Frames {
			chain.Frames[i] = renderFrame(f, c.Frames[i+1:])
		}
		out = append(out, chain)
	}
	return out
}

// shortest keeps the n shortest chains, shortest first, in a stable order.
func shortest(chains []Chain, n int) []Chain {
	sort.SliceStable(chains, func(i, j int) bool { return len(chains[i].Frames) < len(chains[j].Frames) })
	if len(chains) > n {
		chains = chains[:n]
	}
	return chains
}

// cardsByPurl indexes cards by canonical versionless purl, advisory order.
func cardsByPurl(set *CardSet) map[string][]*Card {
	out := map[string][]*Card{}
	for _, c := range set.Cards {
		purl := c.PURL
		if p, err := appreach.ParsePurl(c.PURL); err == nil {
			purl = p.String()
		}
		out[purl] = append(out[purl], c)
	}
	return out
}

// ecosystemOf is the version ordering for a purl's type; the zero value when
// there is none, which makes every range of its cards unknown.
func ecosystemOf(purl string) affected.Ecosystem {
	typ := strings.TrimPrefix(purl, "pkg:")
	if i := strings.IndexByte(typ, '/'); i >= 0 {
		typ = typ[:i]
	}
	eco, _ := affected.ParseEcosystem(typ)
	return eco
}
