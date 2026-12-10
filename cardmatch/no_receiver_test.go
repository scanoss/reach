// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

// Receiver conditions: NOREC alone, NOREC_NOT with a not of its own.
var (
	noReceiverFalse = strings.NewReplacer("NOREC_NOT", "not: {method: [exec]}, receiver: false", "NOREC", "receiver: false")
	noReceiverIdiom = strings.NewReplacer(
		"NOREC_NOT", "not: [{method: [exec]}, {method_regex: '^', receiver: {regex: '.'}}]",
		"NOREC", "not: {method_regex: '^', receiver: {regex: '.'}}")
)

const noReceiverPy = `format: %s
rules:
  acme.bare.eval:
    severity: INFO
    message: m
    meta: {kind: bare}
  acme.bare.merged:
    severity: INFO
    message: m
    meta: {kind: bare}
  acme.bare.flow:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.bare.eval
  match: {method: [eval], NOREC}
- rule: acme.bare.merged
  match: {method: [eval, exec], NOREC_NOT}
- rule: acme.bare.flow
  flow:
    from: {call: [acme.client.ask]}
    to: {method: [eval, exec], NOREC}
    mode: cross-file
`

const noReceiverJS = `format: %s
rules:
  acme.bare.flow:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.bare.flow
  flow:
    from: {call: [acme.client.ask]}
    to: {any: [{method: [eval, Function], NOREC}]}
    mode: cross-file
`

// noReceiverFindings matches card file text, with format and its receiver
// conditions written by cond, on the no_receiver fixture of lang.
func noReceiverFindings(t *testing.T, lang, text, format string, cond *strings.Replacer) []string {
	t.Helper()
	dir := writeCards(t, map[string]string{"cards/acme/x.cards": fmt.Sprintf(cond.Replace(text), format)})
	var got []string
	for _, f := range matchFixtureCards(t, "no_receiver", lang, filepath.Join(dir, "cards")) {
		got = append(got, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
	}
	sort.Strings(got)
	return got
}

// receiver: false in a v4 file matches what the not-receiver idiom matches:
// the calls written without a receiver.
func TestNoReceiverIsTheIdiom(t *testing.T) {
	for _, c := range []struct{ lang, text, want string }{
		{"python", noReceiverPy, "[acme.bare.eval:11 acme.bare.flow:11 acme.bare.flow:23 acme.bare.merged:11]"},
		{"javascript", noReceiverJS, "[acme.bare.flow:16 acme.bare.flow:8]"},
	} {
		t.Run(c.lang, func(t *testing.T) {
			none := noReceiverFindings(t, c.lang, c.text, CardsFormatV4, noReceiverFalse)
			idiom := noReceiverFindings(t, c.lang, c.text, CardsFormatV4, noReceiverIdiom)
			if fmt.Sprint(none) != c.want || fmt.Sprint(idiom) != c.want {
				t.Errorf("receiver: false %v, idiom %v, want %s", none, idiom, c.want)
			}
		})
	}
}

// noReceiverOutcome is what loading and matching card file text gives on
// the python no_receiver fixture: the findings, or the error.
func noReceiverOutcome(t *testing.T, text string) (out string) {
	t.Helper()
	dir := writeCards(t, map[string]string{"cards/acme/x.cards": text})
	defer func() {
		if r := recover(); r != nil {
			out = fmt.Sprint("panic: ", r)
		}
	}()
	a, err := Load("", filepath.Join(dir, "cards"), "", Options{MetadataKey: "meta", LanguageOf: func(string) string { return ecosystemPython }})
	if err != nil {
		return "load: " + err.Error()
	}
	data, err := os.ReadFile(filepath.Join("testdata", "no_receiver", ecosystemPython, "fragment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var frag FragmentJSON
	if err := json.Unmarshal(data, &frag); err != nil {
		t.Fatal(err)
	}
	found, _, err := a.Match(&frag)
	if err != nil {
		return "match: " + err.Error()
	}
	var got []string
	for _, f := range found {
		got = append(got, fmt.Sprintf("%s:%d", f.RuleID, f.Line))
	}
	sort.Strings(got)
	return fmt.Sprint(got)
}

// In a v3 file receiver: false is any other non-string receiver value.
func TestNoReceiverV3Unchanged(t *testing.T) {
	text := noReceiverPy[:strings.Index(noReceiverPy, "- rule: acme.bare.flow\n  flow:")]
	v3 := func(cond string) string {
		r := strings.NewReplacer("NOREC_NOT", "not: {method: [exec]}, receiver: "+cond, "NOREC", "receiver: "+cond)
		return noReceiverOutcome(t, fmt.Sprintf(r.Replace(text), CardsFormatV3))
	}
	// The same outcome, the value aside: the card cannot be evaluated.
	if f, n := v3("false"), v3("5"); strings.Replace(f, "got False", "got 5", 1) != n || !strings.Contains(n, "cannot be evaluated") {
		t.Errorf("v3 receiver: false %s, receiver: 5 %s", f, n)
	}
	if f := v3("false"); f == noReceiverOutcome(t, fmt.Sprintf(noReceiverFalse.Replace(text), CardsFormatV4)) {
		t.Errorf("v3 receiver: false reads as v4: %s", f)
	}
}

// A flow card whose receiver is no value pattern is still skipped.
func TestNoReceiverBadValueSkips(t *testing.T) {
	dir := writeCards(t, map[string]string{"cards/acme/x.cards": fmt.Sprintf(strings.Replace(noReceiverJS, "NOREC", "receiver: 5", 1), CardsFormatV4)})
	a, err := Load("", filepath.Join(dir, "cards"), "", Options{MetadataKey: "meta", LanguageOf: func(string) string { return jsLanguage }})
	if err != nil {
		t.Fatal(err)
	}
	if s := a.Skipped(); len(s) != 1 || !strings.Contains(s[0].Reason, "receiver") {
		t.Errorf("Skipped = %+v", a.Skipped())
	}
}
