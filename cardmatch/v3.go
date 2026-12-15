// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

// Card files v3 (format: scanoss-cards/3): a card file that carries its rules.
// Its rules: block maps each rule id to the rule's severity, message, purl,
// metadata.crypto (crypto) and, when no card can detect it yet, pending. Its
// cards: list holds the v2 card kinds plus site cards: a compiled index entry
// (Entry, without rule_id and metadata, which its rules entry gives) that the
// index matcher runs. A directory of v3 card files is a whole ruleset for the
// matcher: no rule YAML is read.

import (
	"fmt"
	"path/filepath"
	"strings"
)

// CardsFormatV3 is the format key of a v3 card file.
const CardsFormatV3 = "scanoss-cards/3"

var (
	v3FileKeys = setOf("format", "rules", "cards")
	siteKeys   = setOf("rule", "site", "lossy", "note", keyExtract, keyForEach)
	// consumerKeys are NodeConsumer's fields.
	consumerKeys = setOf("via", "callee_regex", "method_regex", "arg_pattern", "use", "constraints", "producers")
)

// cardFile is one parsed card file.
type cardFile struct {
	path, rel string
	doc       *OMap
	v4        bool // format scanoss-cards/4: flow and first_of cards allowed
}

// readCardFiles parses the card files under cardsDir and reports whether
// they are v3. A directory mixing v3 and earlier card files is an error.
func (s *settings) readCardFiles(cardsDir string) ([]cardFile, bool, error) {
	paths, err := pyGlob(cardsDir, s.skipCardDir, func(n string) bool {
		return strings.HasSuffix(n, ".cards") || strings.HasSuffix(n, ".yaml")
	})
	if err != nil {
		return nil, false, err
	}
	var files []cardFile
	v3, older := 0, 0
	for path, parsed := range s.cardDocuments(paths) {
		rel := lenient(filepath.Rel(cardsDir, path))
		var m *OMap
		err := s.tryCard(path, rel, "", func() error {
			if parsed.panicValue != nil {
				panic(parsed.panicValue)
			}
			doc, err := parsed.doc, parsed.err
			if err != nil || !pyTruthy(doc) {
				return err
			}
			file := mustMap(doc, path)
			if f, has := file.Get("format"); has && f != any(CardsFormatV3) && f != any(CardsFormatV4) {
				return fmt.Errorf("%s: card format %v, want %s or %s", path, f, CardsFormatV3, CardsFormatV4)
			}
			m = file
			return nil
		})
		if err != nil {
			return nil, false, err
		}
		if m == nil {
			continue
		}
		files = append(files, cardFile{path: path, rel: rel, doc: m, v4: m.GetOr("format") == any(CardsFormatV4)})
		if m.Has("format") {
			v3++
		} else {
			older++
		}
	}
	if v3 > 0 && older > 0 {
		return nil, false, fmt.Errorf("%s: %d v3 and %d earlier card files; a cards directory holds one format", cardsDir, v3, older)
	}
	return files, v3 > 0, nil
}

// loadV3 builds the index (from site cards) and the hand cards of v3 card
// files. Rules keep the order of their files, and site entries the order of
// their cards, which is the compiler's order of the rules they replace.
func (s *settings) loadV3(files []cardFile) (*Index, *CardSet, error) { //nolint:gocognit,gocyclo // mirrors the reference matcher's control flow branch for branch; the equivalence suites pin it, so a split is a separate change
	table := map[string]ruleInfo{}
	pending := map[string]bool{}
	var records []RuleRecord
	for _, f := range files {
		for _, k := range f.doc.Keys {
			if ks, ok := k.(string); !ok || (!v3FileKeys[ks] && !strings.HasPrefix(ks, "x-")) {
				return nil, nil, fmt.Errorf("%s: unknown key %v", f.path, k)
			}
		}
		rulesAny := f.doc.GetOr("rules")
		if rulesAny == nil {
			continue
		}
		rules := mustMap(rulesAny, f.path+": rules")
		for i, k := range rules.Keys {
			id, ok := k.(string)
			if !ok {
				return nil, nil, fmt.Errorf("%s: rule id %v is not a string", f.path, k)
			}
			if _, dup := table[id]; dup {
				return nil, nil, fmt.Errorf("%s: rule %s is defined twice", f.path, id)
			}
			r := mustMap(rules.Vals[i], f.path+": rule "+id)
			if unk := unknownKeys(r, s.ruleKeys); len(unk) > 0 {
				return nil, nil, fmt.Errorf("%s: rule %s: unknown keys %v", f.path, id, unk)
			}
			meta := &OMap{}
			if cr := r.GetOr(s.metaKey); pyTruthy(cr) {
				meta = mustMap(cr, f.path)
			}
			// A v3 rules entry names no language; the card file's place
			// does, as rulesets ship them (cards/<language>/...): a rule
			// is Rust when its file is under cards/rust/.
			lang := s.languageOf(f.path)
			table[id] = ruleInfo{Meta: meta, Family: languageFamily(lang), Lang: lang}
			records = append(records, s.ruleRecord(id, f.rel, r))
			if pyTruthy(r.GetOr("pending")) {
				pending[id] = true
			}
		}
	}
	set := &CardSet{RuleIDs: map[string]bool{}, Rules: records}
	for _, f := range files {
		set.casts = set.casts || f.v4
	}
	var entries []*OMap
	var entryAlts []*altTag    // parallel to entries: nil but for first_of alternatives
	var entryVals []*valueSpec // parallel to entries: what their cards read as data
	one := func(f cardFile, c *OMap) error {
		rule := asOr[string](c.GetOr("rule"))
		if f.v4 {
			if err := v4Card(c, f.path, rule); err != nil {
				return err
			}
		}
		site, isSite := c.Get("site")
		if !isSite {
			return set.add(c, f.path, s.languageOf(f.path), f.rel, table)
		}
		info, known := table[rule]
		if unk := unknownKeys(c, siteKeys); len(unk) > 0 || !known {
			return fmt.Errorf("%s: bad site card %s %v", f.path, rule, unk)
		}
		if err := info.sameLanguage(f.path, s.languageOf(f.path), rule); err != nil {
			return err
		}
		if unk := consumerUnknown(site); len(unk) > 0 {
			return fmt.Errorf("%s: bad site card %s: unknown keys in a consumer %v", f.path, rule, unk)
		}
		vals, err := loadValueSpec(c)
		if err != nil {
			return fmt.Errorf("%s: bad site card %s: %w", f.path, rule, err)
		}
		entries = append(entries, siteIndexEntry(mustMap(site, f.path), rule, info.Meta, listOf(c.GetOr("lossy"))))
		entryAlts = append(entryAlts, nil)
		entryVals = append(entryVals, vals)
		return nil
	}
	// alternatives loads the cards of a first_of card, all or none.
	alternatives := func(f cardFile, c *OMap) error {
		cards, err := expandFirstOf(c, f.path)
		if err != nil {
			return err
		}
		baseCards, baseEntries := len(set.Cards), len(entries)
		had := map[string]bool{}
		for i, x := range cards {
			r := asOr[string](x.GetOr("rule"))
			if pending[r] {
				return fmt.Errorf("%s: rule %s is pending and has a card (first_of alternative %d)", f.path, r, i)
			}
			had[r] = set.RuleIDs[r]
		}
		done := false
		defer func() { // an alternative that fails or panics leaves none of the card loaded
			if done {
				return
			}
			set.Cards, entries, entryAlts, entryVals = set.Cards[:baseCards], entries[:baseEntries], entryAlts[:baseEntries], entryVals[:baseEntries]
			for r, was := range had {
				if !was {
					delete(set.RuleIDs, r)
				}
			}
		}()
		g := &altGroup{}
		for i, x := range cards {
			n := len(entries)
			if err := one(f, x); err != nil {
				return fmt.Errorf("%w (first_of alternative %d)", err, i)
			}
			t := &altTag{group: g, idx: i}
			if len(entries) > n {
				entryAlts[len(entryAlts)-1] = t
			} else {
				set.Cards[len(set.Cards)-1].alt = t
			}
		}
		done = true
		return nil
	}
	for _, f := range files {
		for _, cAny := range listOf(f.doc.GetOr("cards")) {
			err := s.tryCard(f.path, f.rel, cardRule(cAny), func() error {
				c := mustMap(cAny, f.path)
				rule := asOr[string](c.GetOr("rule"))
				if pending[rule] {
					return fmt.Errorf("%s: rule %s is pending and has a card", f.path, rule)
				}
				if f.v4 && c.Has(keyFirstOf) {
					return alternatives(f, c)
				}
				if !c.Has(keyFlow) {
					return one(f, c)
				}
				if f.v4 {
					noReceiverCards(c)
				}
				fc, err := s.loadFlow(c, f, files, table, pending)
				if isUnknownFlow(err) {
					s.skip(f.path, f.rel, rule, err)
					return nil
				}
				if err != nil {
					return err
				}
				set.flows = append(set.flows, fc)
				if set.flowTargets == nil {
					set.flowTargets = map[*OMap]flowSpec{}
				}
				set.flowTargets[fc.target] = fc.spec
				set.RuleIDs[fc.rule] = true // as a hand card of the rule would
				return nil
			})
			if err != nil {
				return nil, nil, err
			}
		}
	}
	index, err := (&compiledRules{Entries: entries}).index()
	if err != nil {
		return nil, nil, err
	}
	if len(index.Entries) != len(entryAlts) {
		return nil, nil, fmt.Errorf("%d index entries from %d site cards", len(index.Entries), len(entryAlts))
	}
	for i, t := range entryAlts {
		index.Entries[i].alt = t
		index.Entries[i].vals = entryVals[i]
	}
	return index, set, nil
}

// siteIndexEntry is the index entry of a site card: the site with the rule
// id, the rule's metadata.crypto and the card's lossy clauses.
func siteIndexEntry(site *OMap, rule string, meta *OMap, lossy []any) *OMap {
	e := &OMap{}
	for i, k := range site.Keys {
		e.Set(k, site.Vals[i])
	}
	if !e.Has(strTaint) {
		e.Set(strTaint, false)
	}
	if lossy == nil {
		lossy = []any{}
	}
	e.Set("dropped_clauses", lossy)
	e.Set("rule_id", rule)
	e.Set("metadata", meta)
	return e
}

// consumerUnknown are the keys of site's consumers that are not consumer
// fields.
func consumerUnknown(site any) []string {
	m, ok := site.(*OMap)
	if !ok {
		return nil
	}
	var out []string
	for _, c := range listOf(m.GetOr("consumers")) {
		if cm, ok := c.(*OMap); ok {
			out = append(out, unknownKeys(cm, consumerKeys)...)
		}
	}
	return out
}
