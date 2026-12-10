// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const flowValuesHead = `format: scanoss-cards/4
rules:
  acme.flow.run:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.flow.run
`

// flowValuesMatch loads one flow card (flow, the card's flow: block) on
// testdata/flow_call_source/lang and matches it.
func flowValuesMatch(t *testing.T, lang, flow string) (*Assets, []*Finding) {
	t.Helper()
	dir := writeCards(t, map[string]string{"cards/acme/flow.cards": flowValuesHead + flow})
	a, err := Load("", filepath.Join(dir, "cards"), "", Options{MetadataKey: "meta", LanguageOf: func(string) string { return lang }})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	data, err := os.ReadFile(filepath.Join("testdata", "flow_call_source", lang, "fragment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var frag FragmentJSON
	if err := json.Unmarshal(data, &frag); err != nil {
		t.Fatal(err)
	}
	found, _, err := a.Match(&frag)
	if err != nil {
		t.Fatalf("match: %v", err)
	}
	return a, found
}

// A flow card with a value its keys cannot take is skipped like one with an
// unknown key: Load and Match succeed, and Skipped names the card.
func TestFlowCardBadValuesSkip(t *testing.T) {
	const from, to = "    from: {call: [acme.client.ask]}\n", "    to: {call: [acme.shell.run]}\n"
	for name, flow := range map[string]string{
		"flow list":            "  flow: [a]\n",
		"from string":          "  flow:\n    from: param\n" + to,
		"from list":            "  flow:\n    from: [{call: [acme.client.ask]}]\n" + to,
		"from rules list":      "  flow:\n    from: {rules: [a, b]}\n" + to,
		"from rules value map": "  flow:\n    from: {rules: {kind: {shape: 1}}}\n" + to,
		"from call int":        "  flow:\n    from: {call: 5}\n" + to,
		"from when key":        "  flow:\n    from: {call: [acme.client.ask], when: {extra: 1}}\n" + to,
		"to list":              "  flow:\n" + from + "    to: [{call: [acme.shell.run]}]\n",
		"to call map":          "  flow:\n" + from + "    to: {call: {regex: x}}\n",
		"to arity string":      "  flow:\n" + from + "    to: {call: [acme.shell.run], arity: many}\n",
		"to args list":         "  flow:\n" + from + "    to: {call: [acme.shell.run], args: [{extra: 1}]}\n",
		"to args from key":     "  flow:\n" + from + "    to: {call: [acme.shell.run], args: {0: {from: {extra: 1}}}}\n",
		"to when key":          "  flow:\n" + from + "    to: {call: [acme.shell.run], when: {extra: 1}}\n",
		"to inside key":        "  flow:\n" + from + "    to: {call: [acme.shell.run], inside: {extra: 1}}\n",
		"sanitizers list":      "  flow:\n" + from + to + "    sanitizers: [{call: [json.loads]}]\n",
		"sanitizers when key":  "  flow:\n" + from + to + "    sanitizers: {call: [json.loads], when: {extra: 1}}\n",
		"arg list":             "  flow:\n" + from + to + "    arg: [0, 1]\n",
		"arg receiver":         "  flow:\n" + from + to + "    arg: receiver\n",
		"arg any":              "  flow:\n" + from + to + "    arg: any\n",
		"mode list":            "  flow:\n" + from + to + "    mode: [cross-file]\n",
		"unevaluable at match": "  flow:\n" + from + "    to: {method_regex: '(', type: [acme.shell]}\n",
	} {
		for _, lang := range []string{"python", "javascript"} {
			t.Run(name+"/"+lang, func(t *testing.T) {
				a, found := flowValuesMatch(t, lang, flow)
				sk := a.Skipped()
				if len(sk) != 1 || sk[0].Rule != "acme.flow.run" {
					t.Fatalf("skipped %+v, want the flow card", sk)
				}
				for _, f := range found {
					if f.RuleID == "acme.flow.run" {
						t.Errorf("finding of the skipped card at %s:%d", f.File, f.Line)
					}
				}
			})
		}
	}
}

// A flow card Match cannot evaluate is dropped once, with its reason.
func TestFlowCardDroppedAtMatch(t *testing.T) {
	a, _ := flowValuesMatch(t, "python", "  flow:\n    from: {call: [acme.client.ask]}\n    to: {method_regex: '(', type: [acme.shell]}\n")
	if sk := a.Skipped(); len(sk) != 1 || !strings.Contains(sk[0].Reason, "cannot be evaluated") {
		t.Fatalf("skipped %+v, want one card that cannot be evaluated", sk)
	}
}

// The valid card the cases above break loads and reports its flows.
func TestFlowCardValuesBase(t *testing.T) {
	a, found := flowValuesMatch(t, "python", "  flow:\n    from: {call: [acme.client.ask]}\n    to: {call: [acme.shell.run], type: [acme.shell]}\n")
	if len(a.Skipped()) != 0 || len(found) == 0 {
		t.Fatalf("skipped %v, %d findings; want none skipped and findings", a.Skipped(), len(found))
	}
}
