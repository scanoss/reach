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

const foRules = `rules:
  acme.a:
    severity: INFO
    message: m
    meta: {out: text, size: $SIZE}
  acme.b:
    severity: INFO
    message: m
    meta: {out: blob}
  acme.c:
    severity: INFO
    message: m
    meta: {out: blob}
`

// foPy is a v4 Python file whose first card is the given first_of card.
func foPy(card string) string {
	return "format: scanoss-cards/4\n" + foRules + "cards:\n" + card
}

const foPyMake = `- rule: acme.b
  match: {call: acme.client.make}
  first_of:
  - {rule: acme.a, args: {size: {bind: SIZE, regex: '^\d+$'}}}
  - {}
`

// foMatch loads files (paths under cards/) and matches the flow_sources
// fragment of lang: each finding as rule@line, sorted.
func foMatch(t *testing.T, lang string, files map[string]string) []string {
	t.Helper()
	a, err := foLoad(t, lang, files, false)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join("testdata", "flow_sources", lang, "fragment.json"))
	if err != nil {
		t.Fatal(err)
	}
	var frag FragmentJSON
	if err := json.Unmarshal(data, &frag); err != nil {
		t.Fatal(err)
	}
	found, _ := a.mustMatch(t, &frag)
	var out []string
	for _, f := range found {
		out = append(out, fmt.Sprintf("%s@%d", f.RuleID, f.Line))
	}
	sort.Strings(out)
	return out
}

func foLoad(t *testing.T, lang string, files map[string]string, skipBad bool) (*Assets, error) {
	t.Helper()
	dir := writeCards(t, files)
	return Load("", filepath.Join(dir, "cards"), "", Options{MetadataKey: "meta", SkipBadCards: skipBad, LanguageOf: func(string) string { return lang }})
}

// At a call only the lowest-index alternative that matches reports, under
// its own rule; plain cards of two rules both report.
func TestFirstOfOrder(t *testing.T) {
	got := foMatch(t, "python", map[string]string{"cards/x.cards": foPy(foPyMake)})
	if want := "[acme.a@5 acme.b@9]"; fmt.Sprint(got) != want {
		t.Errorf("first_of: %v, want %s", got, want)
	}
	plain := foPy(`- rule: acme.a
  match: {call: acme.client.make, args: {size: {bind: SIZE, regex: '^\d+$'}}}
- rule: acme.b
  match: {call: acme.client.make}
`)
	if got, want := foMatch(t, "python", map[string]string{"cards/x.cards": plain}), "[acme.a@5 acme.b@5 acme.b@9]"; fmt.Sprint(got) != want {
		t.Errorf("plain cards: %v, want %s", got, want)
	}
	// Reversed, the catch-all comes first and nothing after it reports.
	swapped := foPy(`- rule: acme.b
  match: {call: acme.client.make}
  first_of:
  - {args: {color: {bind: C, regex: '.red'}}}
  - {rule: acme.a, args: {size: {bind: SIZE, regex: '^\d+$'}}}
`)
	if got, want := foMatch(t, "python", map[string]string{"cards/x.cards": swapped}), "[acme.a@5 acme.b@9]"; fmt.Sprint(got) != want {
		t.Errorf("disjoint alternatives: %v, want %s", got, want)
	}
	both := foPy(`- rule: acme.b
  match: {call: acme.client.make}
  first_of:
  - {args: {color: {bind: C, regex: '.red'}}}
  - {rule: acme.c, arity: 1}
`)
	if got, want := foMatch(t, "python", map[string]string{"cards/x.cards": both}), "[acme.b@9 acme.c@5]"; fmt.Sprint(got) != want {
		t.Errorf("overlapping alternatives: %v, want %s", got, want)
	}
}

// Site cards: the index pass (receiver/type sites) and the node pass.
func TestFirstOfSites(t *testing.T) {
	py := foPy(`- rule: acme.b
  site:
    receiver: "type"
    type: "acme.client"
    method: "fetch"
    min_arity: 0
    max_arity: null
    method_regex: null
    constraints: []
    not_calls: []
    taint: false
  first_of:
  - {rule: acme.c, args: [{"kind": "ellipsis", "index": 0}], focus_arg: null}
  - {args: [{"kind": "ellipsis", "index": 0}]}
`)
	if got, want := foMatch(t, "python", map[string]string{"cards/x.cards": py}), "[acme.c@17]"; fmt.Sprint(got) != want {
		t.Errorf("python site: %v, want %s", got, want)
	}
	js := strings.Replace(foPy(`- rule: acme.b
  site:
    callee: {bind: text, modules: [acme], path_regex: '^[\w$.]+\.make$'}
    method: "make"
    min_arity: 1
    max_arity: null
    not_calls: []
    taint: false
  first_of:
  - {rule: acme.a, arg_pattern: "{..., size: $SIZE, ...}, ...", constraints: [{metavar: $SIZE, regex: '^\d+$'}]}
  - {arg_pattern: "$X, ...", constraints: []}
`), "$SIZE}", "$S}", 1)
	if got, want := foMatch(t, "javascript", map[string]string{"cards/x.cards": js}), "[acme.a@5 acme.b@9]"; fmt.Sprint(got) != want {
		t.Errorf("javascript site: %v, want %s", got, want)
	}
}

// A flow selects a rule that only an alternative names.
func TestFirstOfFlowSource(t *testing.T) {
	flow := `format: scanoss-cards/4
rules:
  acme.run:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.run
  flow:
    from: {rules: {out: text}}
    to: {call: [acme.shell.run]}
    mode: cross-file
`
	got := foMatch(t, "python", map[string]string{"cards/x.cards": foPy(foPyMake), "cards/flow.cards": flow})
	if want := "[acme.a@5 acme.b@9 acme.run@21]"; fmt.Sprint(got) != want {
		t.Errorf("%v, want %s", got, want)
	}
}

func TestFirstOfRefuses(t *testing.T) {
	for name, c := range map[string]struct{ card, want string }{
		"catch-all not last": {"- rule: acme.b\n  match: {call: acme.client.make}\n  first_of:\n  - {rule: acme.a}\n  - {args: {size: {bind: SIZE, regex: '^[0-9]+$'}}}\n",
			"card acme.b: first_of alternative 0 has no condition and is not last"},
		"repeated": {"- rule: acme.b\n  match: {call: acme.client.make}\n  first_of:\n  - {args: {size: {bind: SIZE, regex: '^[0-9]+$'}}}\n  - {rule: acme.a, args: {size: {bind: SIZE, regex: '^[0-9]+$'}}}\n",
			"card acme.b: first_of alternative 1 repeats alternative 0"},
		"picks the call": {"- rule: acme.b\n  match: {args: {size: {bind: SIZE, regex: '^[0-9]+$'}}}\n  first_of:\n  - {call: acme.client.make}\n  - {}\n",
			"first_of alternative 0: call picks the call"},
		"shared key": {"- rule: acme.b\n  match: {call: acme.client.make, args: {}}\n  first_of:\n  - {args: {size: {bind: SIZE, regex: '^[0-9]+$'}}}\n",
			"first_of alternative 0: args is already in the card's match"},
		"not a list": {"- rule: acme.b\n  match: {call: acme.client.make}\n  first_of: {}\n", "first_of is not a non-empty list"},
		"constant":   {"- rule: acme.b\n  constant: {const: '^X$'}\n  first_of:\n  - {}\n", "first_of applies to a match or site card"},
		"bad rule":   {"- rule: acme.b\n  match: {call: acme.client.make}\n  first_of:\n  - {rule: acme.none, args: {size: {bind: SIZE, regex: '^[0-9]+$'}}}\n", "(first_of alternative 0)"},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := foLoad(t, "python", map[string]string{"cards/x.cards": foPy(c.card)}, false)
			if err == nil || !strings.Contains(err.Error(), c.want) || !strings.Contains(err.Error(), "x.cards") {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// An alternative that cannot load leaves the whole card out under SkipBadCards.
func TestFirstOfSkipsWholeCard(t *testing.T) {
	card := foPy("- rule: acme.b\n  match: {call: acme.client.make}\n  first_of:\n  - {rule: acme.a, args: {size: {bind: SIZE, regex: '^[0-9]+$'}}}\n  - {rule: acme.none}\n" +
		"- rule: acme.c\n  match: {call: acme.client.make}\n")
	a, err := foLoad(t, "python", map[string]string{"cards/x.cards": card}, true)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(a.cards.Cards); n != 1 || a.cards.Cards[0].Rule != "acme.c" || a.cards.RuleIDs["acme.a"] || a.cards.RuleIDs["acme.b"] {
		t.Errorf("cards %d, rules %v", n, a.cards.RuleIDs)
	}
	if sk := a.Skipped(); len(sk) != 1 || sk[0].Rule != "acme.b" {
		t.Errorf("skipped %+v", sk)
	}
}

// requires is no key of a card file: format 4 alone names what a file uses.
func TestRequiresRejected(t *testing.T) {
	for _, format := range []string{CardsFormatV4, CardsFormatV3} {
		text := strings.Replace(foPy(foPyMake), "format: scanoss-cards/4\n", "format: "+format+"\nrequires: [first_of]\n", 1)
		if _, err := foLoad(t, "python", map[string]string{"cards/x.cards": text}, true); err == nil || !strings.Contains(err.Error(), "unknown key requires") {
			t.Errorf("%s: err = %v, want unknown key requires", format, err)
		}
	}
}

// A v3 file reads first_of as any unknown key: the same error,
// and under SkipBadCards the same skipped card.
func TestFirstOfNotInV3(t *testing.T) {
	v3 := func(key string) string {
		return strings.Replace(foPy(strings.Replace(foPyMake, "first_of:", key+":", 1)), "cards/4", "cards/3", 1)
	}
	errOf := func(text string) string {
		_, err := foLoad(t, "python", map[string]string{"cards/x.cards": text}, false)
		if err == nil {
			t.Fatal("v3 file loaded")
		}
		msg := err.Error()
		return msg[strings.Index(msg, "cards/x.cards"):]
	}
	if got, want := errOf(v3("first_of")), strings.ReplaceAll(errOf(v3("zz_key")), "zz_key", "first_of"); got != want {
		t.Errorf("first_of in v3: %q, want %q", got, want)
	}
	skipped := func(text string) []SkippedCard {
		a, err := foLoad(t, "python", map[string]string{"cards/x.cards": text}, true)
		if err != nil {
			t.Fatal(err)
		}
		if len(a.cards.Cards) != 0 {
			t.Errorf("v3 first_of card loaded")
		}
		return a.Skipped()
	}
	got, want := skipped(v3("first_of")), skipped(v3("zz_key"))
	want[0].Reason = strings.ReplaceAll(want[0].Reason, "zz_key", "first_of")
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("skipped %+v, want %+v", got, want)
	}
}
