// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"path/filepath"
	"strings"
	"sync"
)

// DefaultMetadataKey is the rule metadata block a finding carries when
// Options.MetadataKey is empty: metadata.crypto of a rule YAML, crypto of a
// v3 rules entry.
const DefaultMetadataKey = "crypto"

// Options configure a matcher. The zero value is the defaults.
type Options struct {
	// SkipCardDir prunes card directories before parsing. Paths are slash-separated
	// and relative to cardsDir. Nil keeps the complete tree.
	SkipCardDir func(string) bool
	// MetadataKey names the rule metadata block a finding carries
	// (metadata.<key> of a rule YAML, <key> of a v3 rules entry). Empty is
	// DefaultMetadataKey.
	MetadataKey string
	// ExtraRuleKeys are further keys a v3 rules entry may hold, besides the
	// metadata key and severity, message, purl, conditioned and pending.
	ExtraRuleKeys []string
	// LanguageOf is the language of a card file from its path, "" for none.
	// A card file holds cards of its language's rules only, a v3 rule is a
	// Rust rule when its file is a Rust one, and parsed card files are
	// memoised per language. Nil is CardsDirLanguage.
	LanguageOf func(path string) string
	// ConstantComparisons overrides how a constant a comparison, an equals
	// call or a case label reads is reported: ComparisonsAll reports every
	// one, as OpenGrep does, ComparisonsOff none. Empty reports one only when
	// the value compared with it can be that constant.
	ConstantComparisons ComparisonPolicy
	// PyMembership is how a Python constant in an `in` test is reported.
	// Empty reports it as a comparison (only when the compared value can be
	// the constant); ComparisonsAll reports every one, for debugging.
	// Dict, list, tuple and set entries are table entries, always reported.
	PyMembership ComparisonPolicy
	// SkipBadCards makes Load leave out a card it cannot read (unknown keys,
	// a card kind or formula this matcher does not support, a rule the file
	// does not define, a malformed value) instead of failing: the other
	// cards still load, and Assets.Skipped lists the ones left out. A card
	// file that does not parse, or has another format, is left out whole.
	// Rule entries and the cards directory as a whole are still checked
	// strictly.
	SkipBadCards bool
	// ParallelLoad permits concurrent YAML decoding of independent card files.
	// A custom LanguageOf callback keeps loading serial.
	ParallelLoad bool
}

// flowSpec is how one flow card's flows_to target follows its value.
type flowSpec struct {
	crossFile  bool
	sanitizers any // Python call patterns, nil for none
}

// CardsDirLanguage is the language of a card file as rulesets lay them out:
// the directory below the nearest cards/ directory of its path
// (cards/<language>/...), or "" when the path holds none.
func CardsDirLanguage(path string) string {
	parts := strings.Split(filepath.ToSlash(path), "/")
	for i := len(parts) - 2; i > 0; i-- {
		if parts[i-1] == "cards" {
			return parts[i]
		}
	}
	return ""
}

// settings are Options resolved.
type settings struct {
	skipCardDir  func(string) bool
	metaKey      string
	ruleKeys     map[string]bool
	extraKeys    map[string]bool // Options.ExtraRuleKeys
	languageOf   func(string) string
	comparisons  ComparisonPolicy
	membership   ComparisonPolicy
	skipBad      bool
	parallelLoad bool
	skipped      []SkippedCard // the cards Load left out or Match dropped (Assets.Skipped)
	skipMu       sync.Mutex    // guards skipped while matching
}

func (o Options) settings() *settings {
	s := &settings{
		skipCardDir: o.SkipCardDir,
		metaKey:     o.MetadataKey, languageOf: o.LanguageOf,
		comparisons: o.ConstantComparisons, membership: o.PyMembership,
		skipBad: o.SkipBadCards, parallelLoad: o.ParallelLoad && o.LanguageOf == nil,
	}
	if s.metaKey == "" {
		s.metaKey = DefaultMetadataKey
	}
	if s.languageOf == nil {
		s.languageOf = CardsDirLanguage
	}
	s.extraKeys = setOf(o.ExtraRuleKeys...)
	s.ruleKeys = setOf(append([]string{"severity", "message", "purl", s.metaKey, "conditioned", "pending"}, o.ExtraRuleKeys...)...)
	return s
}

// defaults are the zero Options resolved.
var defaults = Options{}.settings()

// applyPolicies sets the comparison policies the options override on fr.
// Assets built without Load (tests) have none.
func (s *settings) applyPolicies(fr *Frag) {
	if s == nil {
		return
	}
	if s.comparisons != "" {
		fr.Comparisons = s.comparisons
	}
	if s.membership != "" {
		fr.Membership = s.membership
	}
}
