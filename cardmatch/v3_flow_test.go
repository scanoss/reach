// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// v3FlowFindings are the findings of testdata/v3_flow/lang under opts,
// as sink line and steps, with the cards of dir (default the testdata's).
func v3FlowFindings(t *testing.T, lang, cardsDir string, opts Options) []string {
	t.Helper()
	root := filepath.Join("testdata", "v3_flow", lang)
	if cardsDir == "" {
		cardsDir = filepath.Join(root, "cards")
	}
	opts.MetadataKey = "meta"
	opts.LanguageOf = func(string) string { return lang }
	a, err := Load("", cardsDir, "", opts)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(root, "fragment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var frag FragmentJSON
	if err := json.Unmarshal(data, &frag); err != nil {
		t.Fatal(err)
	}
	found, _ := a.mustMatch(t, &frag)
	var got []string
	for _, f := range found {
		var steps []string
		for _, st := range f.Flow {
			steps = append(steps, fmt.Sprintf("%s:%d", st.Kind, st.Line))
		}
		got = append(got, fmt.Sprintf("%s@%d[%s]", f.RuleID, f.Line, strings.Join(steps, " ")))
	}
	return got
}

// A flows_to target (Python) or var consumer (JavaScript) of a format-3
// card keeps the value in the call's function: no flow reaches the sink.
func TestV3FlowStaysInFunction(t *testing.T) {
	for _, lang := range []string{"python", "javascript"} {
		if got := fmt.Sprint(v3FlowFindings(t, lang, "", Options{})); got != "[]" {
			t.Errorf("%s: %s, want []", lang, got)
		}
	}
}

// A v4 flow card sets the mode and sanitizers of its own sink.
func TestFlowCardOwnsItsMode(t *testing.T) {
	py := `# rulesetguard: invented
format: scanoss-cards/4
rules:
  acme.make.text:
    severity: INFO
    message: m
    meta: {out: text}
  acme.flow.run:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.make.text
  match: {call: acme.client.make}
- rule: acme.flow.run
  flow:
    from: {rules: {out: text}}
    to: {call: [acme.shell.run]}
    mode: MODE
`
	for mode, want := range map[string]string{
		"cross-file":    "[acme.flow.run@10[source:6 return:14 call_arg:14 parameter:9 sink:10]]",
		"same-function": "[]",
	} {
		card := strings.Replace(py, "MODE", mode, 1)
		if mode == "cross-file" {
			card = strings.Replace(card, "    mode:", "    sanitizers: {call: [json.loads]}\n    mode:", 1)
		}
		dir := writeCards(t, map[string]string{"cards/flow.cards": card})
		var got []string
		for _, f := range v3FlowFindings(t, "python", filepath.Join(dir, "cards"), Options{}) {
			if strings.HasPrefix(f, "acme.flow.run") {
				got = append(got, f)
			}
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%s: %v, want %s", mode, got, want)
		}
	}
}

// Cross-file mode and sanitizers are no card keys: a flows_to target or a
// consumer that sets them fails to load as an unknown key does, in v3 and v4.
// Only a flow card sets them.
func TestFlowKeysRefused(t *testing.T) {
	py, err := os.ReadFile(filepath.Join("testdata", "v3_flow", "python", "cards", "acme", "flow.cards"))
	if err != nil {
		t.Fatal(err)
	}
	js, err := os.ReadFile(filepath.Join("testdata", "v3_flow", "javascript", "cards", "acme", "flow.cards"))
	if err != nil {
		t.Fatal(err)
	}
	pyTo := "to: {call: [acme.shell.run]}}"
	for name, c := range map[string]struct{ lang, file, want string }{
		"flows_to flow":       {"python", strings.Replace(string(py), pyTo, "to: {call: [acme.shell.run]}, flow: cross-file}", 1), "unknown keys in flows_to ['flow']"},
		"flows_to sanitizers": {"python", strings.Replace(string(py), pyTo, "to: {call: [acme.shell.run]}, sanitizers: {call: [json.loads]}}", 1), "unknown keys in flows_to ['sanitizers']"},
		"flows_to flow v4": {"python", strings.Replace(strings.Replace(string(py), CardsFormatV3, CardsFormatV4, 1), pyTo, "to: {call: [acme.shell.run]}, flow: cross-file}", 1),
			"unknown keys in flows_to ['flow']"},
		"flows_to mode v4": {"python", strings.Replace(strings.Replace(string(py), CardsFormatV3, CardsFormatV4, 1), pyTo, "to: {call: [acme.shell.run]}, mode: cross-file}", 1),
			"unknown keys in flows_to ['mode']"},
		"consumer flow": {"javascript", strings.Replace(string(js), "{via: var,", "{via: var, flow: cross-file,", 1), "unknown keys in a consumer ['flow']"},
		"consumer flow v4": {"javascript", strings.Replace(strings.Replace(string(js), CardsFormatV3, CardsFormatV4, 1), "{via: var,", "{via: var, flow: cross-file,", 1),
			"unknown keys in a consumer ['flow']"},
		"consumer sanitizers": {"javascript", strings.Replace(string(js), "{via: var,", "{via: var, sanitizers: ['^x$'],", 1), "unknown keys in a consumer ['sanitizers']"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := filepath.Join(writeCards(t, map[string]string{"cards/" + c.lang + "/x.cards": c.file}), "cards")
			_, err := Load("", dir, "", Options{MetadataKey: "meta"})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			a, err := Load("", dir, "", Options{MetadataKey: "meta", SkipBadCards: true})
			if err != nil {
				t.Fatal(err)
			}
			if sk := a.Skipped(); len(sk) != 1 || !strings.Contains(sk[0].Reason, c.want) {
				t.Errorf("skipped %v, want one card: %s", sk, c.want)
			}
		})
	}
}
