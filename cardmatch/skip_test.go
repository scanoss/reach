// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"path/filepath"
	"strings"
	"testing"
)

// skippedSummary is the file, rule and a reason fragment of each skipped card.
func skippedSummary(t *testing.T, got []SkippedCard, want [][3]string) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("skipped = %+v, want %d entries", got, len(want))
	}
	for i, w := range want {
		g := got[i]
		if g.File != w[0] || g.Rule != w[1] || !strings.Contains(g.Reason, w[2]) {
			t.Errorf("skipped[%d] = %+v, want file %q rule %q reason containing %q", i, g, w[0], w[1], w[2])
		}
	}
}

// Under SkipBadCards, a card the matcher cannot read is left out and
// listed, and the good cards next to it still load; without it the load
// fails, as before.
func TestLoadV3SkipBadCards(t *testing.T) {
	bad := `format: scanoss-cards/3
rules:
  example.future:
    severity: "INFO"
    message: "Future"
    crypto: {assetType: "algorithm"}
  example.kept:
    severity: "INFO"
    message: "Kept"
    crypto: {assetType: "algorithm"}
cards:
- rule: example.future
  quantum: {pattern: example_f()}
- just a string
- rule: example.unknown
  match: {call: example.Unknown.make}
- rule: example.kept
  match: {call: example.Kept.make}
`
	files := map[string]string{
		"cards/java/a/rules.cards": v3Synthetic,
		"cards/java/b/rules.cards": bad,
		"cards/java/c/rules.cards": "format: scanoss-cards/3\ncards: [unclosed\n",
		"cards/java/d/rules.cards": strings.Replace(v3Synthetic, "scanoss-cards/3", "scanoss-cards/9", 1),
	}
	cards := filepath.Join(writeCards(t, files), "cards")

	if _, err := Load("", cards, "", Options{}); err == nil {
		t.Fatal("the strict load accepted bad cards")
	}

	a, err := Load("", cards, "", Options{SkipBadCards: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.index.Entries) != 1 || a.index.Entries[0].RuleID != "example.site" {
		t.Errorf("index = %+v, want the site card of a/", a.index.Entries)
	}
	var rules []string
	for _, c := range a.cards.Cards {
		rules = append(rules, c.Rule)
	}
	if strings.Join(rules, ",") != "example.hand,example.kept" {
		t.Errorf("hand cards = %v, want example.hand,example.kept", rules)
	}
	// Whole files are read, and skipped, before any card.
	skippedSummary(t, a.Skipped(), [][3]string{
		{"java/c/rules.cards", "", "yaml: line 1"},
		{"java/d/rules.cards", "", "card format scanoss-cards/9"},
		{"java/b/rules.cards", "example.future", "bad card example.future: unknown keys ['quantum']"},
		{"java/b/rules.cards", "", "expected a mapping"},
		{"java/b/rules.cards", "example.unknown", "no rule with this id"},
	})
}

// The strict load names the first bad card, as before SkipBadCards.
func TestLoadV3StrictNamesBadCard(t *testing.T) {
	dir := writeCards(t, map[string]string{"cards/java/rules.cards": formulaV3(
		map[string]string{"example.r": `{assetType: "algorithm"}`}, "- rule: example.r\n  quantum: {pattern: example_f()}\n")})
	_, err := Load("", filepath.Join(dir, "cards"), "", Options{})
	if err == nil || !strings.Contains(err.Error(), "bad card example.r: unknown keys ['quantum']") {
		t.Errorf("err = %v, want the bad card", err)
	}
}

// Cards of the earlier format, read with a rules directory, skip the same
// way, and each skipped card is listed once.
func TestLoadCardsSkipBadCards(t *testing.T) {
	dir := writeCards(t, map[string]string{
		"rules/rules.yaml": "rules:\n- id: example-r\n  languages: [java]\n  message: m\n  severity: INFO\n" +
			"  metadata: {crypto: {assetType: algorithm}}\n  pattern: example.make()\n",
		"cards/good.cards":   "cards:\n- rule: example-r\n  match: {call: example.Kept.make}\n- rule: example-r\n  quantum: {}\n",
		"cards/broken.cards": "cards: [unclosed\n",
	})
	a, err := Load("", filepath.Join(dir, "cards"), filepath.Join(dir, "rules"), Options{SkipBadCards: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(a.cards.Cards) != 1 || a.cards.Cards[0].Rule != "example-r" {
		t.Errorf("hand cards = %+v, want the good card", a.cards.Cards)
	}
	skippedSummary(t, a.Skipped(), [][3]string{
		{"broken.cards", "", "yaml: line 1"},
		{"good.cards", "example-r", "unknown keys ['quantum']"},
	})
}
