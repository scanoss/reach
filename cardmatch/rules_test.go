// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"testing"
)

// Rules hands a domain the entries as written: metadata block, extra keys and
// nested values, in file order.
func TestAssetsRules(t *testing.T) {
	dir := writeCards(t, map[string]string{"cards/python/lib/a.cards": `format: scanoss-cards/3
rules:
  acme.one:
    severity: HIGH
    message: "one"
    purl: pkg:pypi/acme
    affected: [{introduced: "0", fixed: "1.2"}]
    targets: [{function: "acme.(load)#1", role: trigger}]
    acme: {id: A-1, partial: false, n: 3}
  acme.two:
    severity: LOW
    message: "two"
    pending: "later"
cards: []
`})
	a, err := Load("", dir, "", Options{MetadataKey: "acme", ExtraRuleKeys: []string{"affected", "targets"}})
	if err != nil {
		t.Fatal(err)
	}
	rules := a.Rules()
	if len(rules) != 2 || rules[0].ID != "acme.one" || rules[1].ID != "acme.two" {
		t.Fatalf("rules = %+v", rules)
	}
	one := rules[0]
	if one.Severity != "HIGH" || one.PURL != "pkg:pypi/acme" || one.File != "cards/python/lib/a.cards" {
		t.Errorf("entry = %+v", one)
	}
	got, _ := json.Marshal(map[string]any{"meta": one.Metadata, "extra": one.Extra})
	want := `{"extra":{"affected":[{"fixed":"1.2","introduced":"0"}],"targets":[{"function":"acme.(load)#1","role":"trigger"}]},"meta":{"id":"A-1","n":3,"partial":false}}`
	if string(got) != want {
		t.Errorf("values = %s\nwant     %s", got, want)
	}
	if rules[1].Pending != "later" || len(rules[1].Extra) != 0 || len(rules[1].Metadata) != 0 {
		t.Errorf("second entry = %+v", rules[1])
	}
}
