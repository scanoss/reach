// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package cardmatch is the PoC card matcher (symbol-index PoC, gomatch/) copied as a library:
// a compiled index plus hand-written cards matched against the call sites of a graph fragment.
// The matching code (cards.go, frag.go, index.go, pyre.go, pyyaml.go, text.go) is the PoC's,
// unchanged apart from the package name, the yaml import path, the call site carried on a Finding,
// the string form of non-string metadata values, and the OpenGrep precision rules of frag.go
// (receiverClass, receiverless, delegation), findingKey's column, constant references at any
// position, and declaration cards, casts and assigned_type read from the fragment's declarations
// and casts (graph-fragment-1.18). A Python fragment is read in a Python mode (python.go,
// the PoC's pymatch.py). This file is the only API.
package cardmatch

import (
	"encoding/json"
	"fmt"
	"github.com/scanoss/reach/literal"
	"math/big"
	"sort"
	"strconv"
	"strings"
	"sync"
)

// Assets is what the matcher loads once: the compiled index and the hand cards.
type Assets struct {
	index *Index
	cards *CardSet
	node  *nodeIndex // the node entries indexed, built by the first node match
	opts  *settings
}

// matching serializes the matcher: it memoises regex results and per-pattern
// method tests in package-level maps, so one load or match runs at a time in
// the process, whatever Assets it uses (an offline scan mines several
// dependencies at once, each with its own).
var matching sync.Mutex

// Load reads the compiled index (compile_rules.py) and the hand cards. rulesDir is the rules
// directory the cards take their metadata.crypto templates from. An empty indexPath compiles the
// index from the rules in rulesDir (CompileIndex) instead of reading one.
//
// When cardsDir holds v3 card files (CardsFormatV3), they are the whole ruleset: their site
// cards are the index and their rules entries the metadata; rulesDir is not read.
func Load(indexPath, cardsDir, rulesDir string, opts Options) (*Assets, error) {
	matching.Lock()
	defer matching.Unlock()
	s := opts.settings()
	if cardsDir != "" { //nolint:nestif // mirrors the reference matcher's control flow branch for branch; the equivalence suites pin it, so a split is a separate change
		files, v3, err := s.readCardFiles(cardsDir)
		if err != nil {
			return nil, err
		}
		if v3 {
			if indexPath != "" {
				return nil, fmt.Errorf("a compiled index does not apply to v3 card files (%s)", cardsDir)
			}
			index, cards, err := s.loadV3(files)
			if err != nil {
				return nil, err
			}
			return &Assets{index: index, cards: cards, opts: s}, nil
		}
	}
	var index *Index
	var err error
	if indexPath == "" {
		index, err = s.compileIndex(rulesDir)
	} else {
		index, err = loadIndex(indexPath)
	}
	if err != nil {
		return nil, err
	}
	s.skipped = nil // loadCards reads the card files readCardFiles read again
	cards, err := s.loadCards(cardsDir, rulesDir)
	if err != nil {
		return nil, err
	}
	return &Assets{index: index, cards: cards, opts: s}, nil
}

// ReadsFlowTrees reports whether matching reads the value flow trees a
// fragment carries only when parsed with callgraph.WithFlowReturns.
func (a *Assets) ReadsFlowTrees() bool {
	return a.cards != nil && len(a.cards.flows) > 0
}

// ReadsValueBindings reports whether a card reads values as data (let,
// each): only then is a graph parsed with callgraph.WithValueBindings of use.
func (a *Assets) ReadsValueBindings() bool {
	if a.index != nil {
		for i := range a.index.Entries {
			if a.index.Entries[i].vals != nil {
				return true
			}
		}
	}
	if a.cards != nil {
		for _, c := range a.cards.Cards {
			if c.vals != nil {
				return true
			}
		}
		for _, e := range a.cards.Formula {
			if e.vals != nil {
				return true
			}
		}
	}
	return false
}

// Match is gomatch's run: the findings of the compiled index (minus the rules that have a hand
// card) plus the cards', with metadata filled the way crypto-finder fills it. It also returns
// the number of call sites looked at. A card or rule the matcher cannot evaluate is an error
// naming it, never a panic.
func (a *Assets) Match(frag *FragmentJSON) (findings []*Finding, sites int, err error) {
	matching.Lock()
	defer matching.Unlock()
	defer func() {
		if r := recover(); r != nil {
			findings, sites, err = nil, 0, matchError(r)
		}
	}()
	found, n := a.match(frag)
	return found, n, nil
}

// cardPanic is a panic raised while a hand card was evaluated, with the card.
type cardPanic struct {
	card  *Card
	cause any
}

// matchError is the error of a panic recovered from a match.
func matchError(r any) error {
	if p, ok := r.(cardPanic); ok {
		return fmt.Errorf("cards: card %s (%s) cannot be evaluated: %v", p.card.Rule, p.card.File, p.cause)
	}
	return fmt.Errorf("cards: a card or rule cannot be evaluated: %v", r)
}

func (a *Assets) match(frag *FragmentJSON) ([]*Finding, int) {
	if a.cards.casts && frag.node() {
		// Reading casts is a v4 feature: a v3-only ruleset matches as before.
		cp := *frag
		cp.casts = true
		frag = &cp
	}
	fr := newFrag(frag)
	if fr.Node {
		fr.flows = a.cards.flowTargets
		return expandValues(a.matchNode(fr), frag, literal.JavaScript), len(fr.Sites)
	}
	fr.ResolveParams = true
	a.opts.applyPolicies(fr)
	fr.flows = a.cards.flowTargets
	if frag.c() {
		return matchC(a, fr), len(fr.Sites)
	}
	if frag.rust() {
		return matchRust(a, fr), len(fr.Sites)
	}
	var compiled []*Entry
	for _, e := range a.index.Entries {
		if !a.cards.RuleIDs[e.RuleID] && e.Callee == nil && e.Rust == nil && e.C == nil {
			compiled = append(compiled, e)
		}
	}
	found := matchIndex(compiled, fr, true, "cf")
	found = append(found, matchCards(a.cards.Cards, fr)...)
	if len(a.cards.flows) > 0 {
		found = append(found, a.opts.matchFlows(a.cards.flows, fr, found)...)
	}
	if fr.Python {
		return dropRepeats(expandValues(found, frag, literal.Python)), len(fr.Sites)
	}
	return expandValues(found, frag, ""), len(fr.Sites)
}

// matchNode is Match for a node fragment: the compiled node entries of the
// rules without a hand card, and the entries of the `javascript:` hand cards
// (formula_card.go). The hand-card DSL does not run on node fragments.
func (a *Assets) matchNode(fr *Frag) []*Finding {
	if a.node == nil {
		a.node = buildNodeIndex(a.entries(func(e *Entry) bool { return e.Callee != nil }))
	}
	found := matchNodeIndex(a.node, fr)
	if len(a.cards.flows) > 0 {
		found = append(found, a.opts.matchFlows(a.cards.flows, fr, found)...)
	}
	return found
}

// entries are the index entries of kind of the rules without a hand card,
// then the formula hand cards' entries of kind.
func (a *Assets) entries(kind func(*Entry) bool) []*Entry {
	var out []*Entry
	for _, e := range a.index.Entries {
		if kind(e) && !a.cards.RuleIDs[e.RuleID] {
			out = append(out, e)
		}
	}
	for _, e := range a.cards.Formula {
		if kind(e) {
			out = append(out, e)
		}
	}
	return out
}

// dropRepeats keeps one of the findings that report the same rule at the
// same position with the same value and metadata: the variants of one
// Python call (pyValueVariants) find the same asset again whenever the
// rule does not read the argument they differ in.
func dropRepeats(found []*Finding) []*Finding {
	seen := make(map[string]bool, len(found))
	out := found[:0]
	for _, f := range found {
		if key := repeatKey(f); !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	return out
}

// repeatKey is what makes two findings the same one: rule, position, value,
// metadata and, for an entry of a card's each, the entry.
func repeatKey(f *Finding) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s\x00%s\x00%d:%v\x00%d:%v\x00", f.RuleID, f.File, f.Line, f.LineOK, f.Col, f.ColOK)
	if f.Value != nil {
		b.WriteString("v" + *f.Value)
	}
	b.WriteString("\x00" + jsonValue(f.Metadata))
	if f.Flow != nil {
		b.WriteString("\x00" + f.Caller) // a cross-file flow per outermost function
	}
	if f.Each != nil {
		fmt.Fprintf(&b, "\x00%d\x00%s", f.Each.Index, f.Each.Key)
	}
	return b.String()
}

// MetadataFields returns a finding's filled rule metadata (Options.MetadataKey) as a map.
func (f *Finding) MetadataFields() map[string]any { return metadataFields(f.Metadata) }

func metadataFields(m *OMap) map[string]any {
	out := make(map[string]any, len(m.Keys))
	for i, k := range m.Keys {
		name, ok := k.(string)
		if !ok {
			name = pyStr(k)
		}
		out[name] = m.Vals[i]
	}
	return out
}

// metadataStr is the string a filled metadata value takes when it is not a string: booleans
// in lower case, numbers as written.
func metadataStr(v any) string {
	if b, ok := v.(bool); ok {
		return strconv.FormatBool(b)
	}
	return pyStr(v)
}

func jstr(s string) string {
	b := lenient(json.Marshal(s))
	return string(b)
}

// jsonValue writes a loaded value as JSON, keeping map order (the compiled index, the tests).
func jsonValue(v any) string {
	switch x := v.(type) {
	case string:
		return jstr(x)
	case jsonNumber:
		return string(x)
	case nil:
		return "null"
	case bool:
		return strconv.FormatBool(x)
	case int64:
		return strconv.FormatInt(x, 10)
	case *big.Int:
		return x.String()
	case float64:
		return pyFloatRepr(x)
	case *OMap:
		parts := make([]string, len(x.Keys))
		for i := range x.Keys {
			k, ok := x.Keys[i].(string)
			if !ok {
				k = pyStr(x.Keys[i])
			}
			parts[i] = jstr(k) + ": " + jsonValue(x.Vals[i])
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case map[string]any: // a value a let or each variable read (values.go)
		keys := make([]string, 0, len(x))
		for k := range x {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(x))
		for _, k := range keys {
			parts = append(parts, jstr(k)+": "+jsonValue(x[k]))
		}
		return "{" + strings.Join(parts, ", ") + "}"
	case []any:
		parts := make([]string, len(x))
		for i, e := range x {
			parts[i] = jsonValue(e)
		}
		return "[" + strings.Join(parts, ", ") + "]"
	}
	return jstr(pyStr(v))
}
