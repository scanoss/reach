// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

// Formula hand cards. The hand-card DSL (match, constant, declaration, store)
// runs on the Java, Python, Go, Ruby and C# fragments only. A Rust, C, C++ or
// JavaScript/TypeScript rule gets its hand card as a rule formula instead,
// under a key naming the language: `rust:`, `c:`, `cpp:` or `javascript:`.
// The language's compiler reads the formula (pattern, patterns or
// pattern-either, with the clauses that compiler accepts), the same compiler
// that gives the rules their site cards.
//
//	cards:
//	- rule: <rule id>
//	  c:
//	    patterns:
//	    - pattern: acme_set_group($CTX, $GROUP)
//	    - metavariable-regex: {metavariable: $GROUP, regex: '^"(?P<group>[\w-]+)"$'}
//	- rule: <rule id>
//	  javascript:
//	    pattern: acme.createKeyAgreement($CURVE)
//
// The card compiles into index entries carrying the rule id and the rule's
// metadata (or the card's own), which replace every compiled entry of the
// rule: the rule's site cards and, for rules read from YAML, its compiled
// entries. Only the language's matcher runs them. A metadata value takes a
// metavariable or a named regex group the formula binds ($GROUP, $bits), as
// the rule's site entries do.
//
// `c:` compiles the formula as C and `cpp:` as C++ (C++ reads qualified
// names, templates and constructions); both run in the C matcher, on C and
// C++ fragments, and both may hand-card a C or a C++ rule.
//
// A Rust card's positive may also be a type alias, `type $A = acme_mode::$D<$C>;`,
// which matches the type alias items of a graph-fragment-1.27: $A binds the
// alias name, the aliased type unifies as written (every path segment and
// its generics; a metavariable binds the written type, `acme::Blk128`), and
// the finding spans the `type` keyword to the end of the item, as a
// pattern-regex over the alias reports it. A rule YAML's type item positive
// stays held: OpenGrep 1.33.1 reads it with other semantics
// (rustAliasServable).

import "fmt"

// The rule families a formula hand card belongs to: the matcher its entries
// run in. A rule of no family takes the hand-card DSL.
const (
	familyRust = "rust"
	familyC    = "c" // C and C++
	familyNode = "node"
)

// keyRustCard is the card kind of a Rust hand card.
const keyRustCard = "rust"

// formulaCard is a formula hand card kind: the family of the rules it may
// replace and the languages its formula compiles under.
type formulaCard struct {
	family    string
	languages []any
	// rules names the family in an error.
	rules string
}

// formulaCards are the formula hand card kinds, by card key.
var formulaCards = map[string]formulaCard{
	keyRustCard:  {family: familyRust, languages: []any{ecosystemRust}, rules: "rust"},
	ecosystemC:   {family: familyC, languages: []any{ecosystemC}, rules: "c or cpp"},
	ecosystemCPP: {family: familyC, languages: []any{ecosystemCPP}, rules: "c or cpp"},
	jsLanguage:   {family: familyNode, languages: []any{jsLanguage}, rules: "javascript or typescript"},
}

// jsLanguage is the card key and the cards/ directory of JavaScript and
// TypeScript rules.
const jsLanguage = "javascript"

// formulaCardKeys are the keys a formula hand card takes besides its kind:
// the DSL card refinements (with, not_in, lossy, ...) do not apply to it.
var formulaCardKeys = setOf("rule", "metadata", "note", keyExtract, keyForEach)

// languageFamily is the family of the rules of a cards/<lang>/ directory.
func languageFamily(lang string) string {
	switch lang {
	case ecosystemRust:
		return familyRust
	case ecosystemC, ecosystemCPP:
		return familyC
	case jsLanguage, "typescript":
		return familyNode
	}
	return ""
}

// ruleFamily is the family of a rule read from YAML, by its languages.
func ruleFamily(r *OMap) string {
	switch {
	case rustRule(r):
		return familyRust
	case cRule(r):
		return familyC
	case nodeRule(r):
		return familyNode
	}
	return ""
}

// formulaKind is the formula card kind of c: its key and kind, ok=false for
// a DSL card.
func formulaKind(c *OMap) (string, formulaCard, bool) {
	for _, k := range c.Keys {
		if ks, isStr := k.(string); isStr {
			if fc, ok := formulaCards[ks]; ok {
				return ks, fc, true
			}
		}
	}
	return "", formulaCard{}, false
}

// addFormula loads the formula hand card c of kind key for rule, whose
// formula is f. A card the compiler would skip is an error naming the card
// and the reason: a hand card never silently matches nothing.
func (set *CardSet) addFormula(c *OMap, key string, kind formulaCard, f any, path, rule string, info ruleInfo, vals *valueSpec) error {
	allowed := setOf(key)
	for k := range formulaCardKeys {
		allowed[k] = true
	}
	if unk := unknownKeys(c, allowed); len(unk) > 0 {
		return fmt.Errorf("%s: bad %s card %s %v", path, key, rule, unk)
	}
	if info.Family != kind.family {
		// The card would drop the rule's entries from its own matcher
		// and run only in this kind's.
		return fmt.Errorf("%s: %s card %s: %s is not a %s rule", path, key, rule, rule, kind.rules)
	}
	if info.Taint {
		return fmt.Errorf("%s: %s card %s: a %s card replaces a search rule; %s is a taint rule", path, key, rule, key, rule)
	}
	formula, ok := f.(*OMap)
	if !ok || formula.Len() != 1 || !setOf(keyPattern, keyPatterns, keyPatternEither)[asOr[string](formula.Keys[0])] {
		return fmt.Errorf("%s: %s card %s: want one of pattern, patterns, pattern-either", path, key, rule)
	}
	r := omap("id", rule, "languages", kind.languages, formula.Keys[0], formula.Vals[0])
	sinks, err := compileRule(r, false)
	if err != nil {
		if s, isSkip := asSkip(err); isSkip {
			return fmt.Errorf("%s: %s card %s does not compile: %s", path, key, rule, s.reason)
		}
		return fmt.Errorf("%s: %s card %s: %w", path, key, rule, err)
	}
	var meta any = info.Meta
	if md := c.GetOr("metadata"); pyTruthy(md) {
		meta = mustMap(md, path)
	}
	for _, s := range sinks {
		s.Set("rule_id", rule)
		s.Set(strTaint, false)
		s.Set("metadata", meta)
	}
	ix, err := (&compiledRules{Entries: sinks}).index()
	if err != nil {
		return fmt.Errorf("%s: %s card %s: %w", path, key, rule, err)
	}
	for _, e := range ix.Entries {
		e.vals = vals
	}
	set.Formula = append(set.Formula, ix.Entries...)
	set.RuleIDs[rule] = true
	return nil
}

// familyCardKeys names the formula card keys of each family in an error.
var familyCardKeys = map[string]string{
	familyRust: "rust:",
	familyC:    "c: or cpp:",
	familyNode: "javascript:",
}
