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

const v4Opts = "meta"

const v4PySources = `format: scanoss-cards/3
rules:
  acme.make.text:
    severity: INFO
    message: m
    meta: {kind: maker, out: text}
  acme.make.blob:
    severity: INFO
    message: m
    meta: {kind: maker, out: blob}
  acme.make.later:
    severity: INFO
    message: m
    meta: {kind: maker, out: text}
    pending: "not yet"
cards:
- rule: acme.make.text
  match: {call: [acme.Maker.make, acme.Maker.amake], args: {size: {bind: SIZE}}}
- rule: acme.make.text
  match: {call: acme.Maker.make}
- rule: acme.make.blob
  match: {call: acme.Blob.make}
`

const v4PyFlow = `format: scanoss-cards/4
rules:
  acme.flow.run:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.flow.run
  match: {method: [go], flows_to: {arg: 0, to: {call: [acme.shell.run]}}}
- rule: acme.flow.run
  flow:
    from: {rules: {out: text}}
    to: {call: [acme.shell.run]}
    sanitizers: {call: [acme.shell.quote]}
    mode: cross-file
`

const v4JSSources = `format: scanoss-cards/3
rules:
  acme.js.text:
    severity: INFO
    message: m
    meta: {out: text}
  acme.js.blob:
    severity: INFO
    message: m
    meta: {out: blob}
cards:
- rule: acme.js.text
  site:
    callee: {bind: text, modules: [acme], path_regex: '^[\w$.]+\.make$'}
    method: "make"
    min_arity: 1
    max_arity: null
    arg_pattern: "{..., size: $S, ...}, ..."
    constraints: [{metavar: $S, regex: '^\d+$'}]
    not_calls: []
    taint: false
- rule: acme.js.text
  site:
    callee: {bind: text, modules: [acme], path_regex: '^[\w$.]+\.make$'}
    method: "make"
    min_arity: 1
    max_arity: null
    arg_pattern: "{..., size: $S, ...}, ..."
    constraints: [{metavar: $S, regex: '^\D'}]
    not_calls: []
    taint: false
- rule: acme.js.text
  site:
    callee: {bind: import, modules: [acme], path: once}
    method: "once"
    min_arity: 1
    max_arity: 1
    arg_pattern: "$X"
    constraints: []
    not_calls: []
    taint: false
- rule: acme.js.blob
  site:
    callee: {bind: import, modules: [acme], path: blob}
    method: "blob"
    min_arity: 0
    max_arity: null
    arg_pattern: "..."
    constraints: []
    not_calls: []
    taint: false
`

const v4JSFlow = `format: scanoss-cards/4
rules:
  acme.js.run:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.js.run
  flow:
    from: {rules: {out: text}}
    to: {call: [shell.run]}
    sanitizers: {call: [JSON.parse]}
    mode: cross-file
`

// loadedForm is a loaded ruleset as text: its index entries and hand cards.
func loadedForm(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := writeCards(t, files)
	a, err := Load("", filepath.Join(dir, "cards"), "", Options{MetadataKey: v4Opts})
	if err != nil {
		t.Fatal(err)
	}
	entries, err := json.Marshal(a.index.Entries)
	if err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	b.Write(entries)
	for _, c := range a.cards.Cards {
		b.WriteString("\n" + c.Rule + " " + c.File + " " + pyRepr(c.Match) + " " + pyRepr(c.Metadata))
	}
	return b.String()
}

// A v3 ruleset loads the same with format scanoss-cards/4: v4 only adds flow cards.
func TestLoadV4SameAsV3(t *testing.T) {
	v3 := map[string]string{"cards/python/a/x.cards": v4PySources, "cards/javascript/a/x.cards": v4JSSources}
	v4 := map[string]string{}
	for k, v := range v3 {
		v4[k] = strings.Replace(v, CardsFormatV3, CardsFormatV4, 1)
	}
	if a, b := loadedForm(t, v3), loadedForm(t, v4); a != b {
		t.Errorf("v4 load differs:\n%s\nvs\n%s", a, b)
	}
}

// A flow card adds no card or entry: it is matched after them. Its sources
// are the non-pending rules of its language whose metadata has its fields.
func TestLoadV4FlowSelects(t *testing.T) {
	files := map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": v4PyFlow, "cards/javascript/a/x.cards": v4JSSources, "cards/javascript/b/flow.cards": v4JSFlow}
	without := map[string]string{"cards/python/a/x.cards": v4PySources, "cards/javascript/a/x.cards": v4JSSources,
		"cards/python/b/flow.cards": strings.Replace(v4PyFlow, v4PyFlow[strings.Index(v4PyFlow, "- rule: acme.flow.run\n  flow:"):], "", 1)}
	if got, want := loadedForm(t, files), loadedForm(t, without); got != want {
		t.Errorf("flow cards changed the cards:\n%s\nwant\n%s", got, want)
	}
	a, err := Load("", filepath.Join(writeCards(t, files), "cards"), "", Options{MetadataKey: v4Opts})
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, fc := range a.cards.flows {
		var ids []string
		for id := range fc.sources {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		got = append(got, fc.rule+" "+strings.Join(ids, ","))
	}
	sort.Strings(got)
	if want := []string{"acme.flow.run acme.make.text", "acme.js.run acme.js.text"}; fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("flows %v, want %v", got, want)
	}
}

func TestLoadV4Refuses(t *testing.T) {
	flow := func(old, repl string) string { return strings.Replace(v4PyFlow, old, repl, 1) }
	for name, c := range map[string]struct{ flow, want string }{
		"flow in a v3 file":             {strings.Replace(v4PyFlow, CardsFormatV4, CardsFormatV3, 1), "flow cards need format " + CardsFormatV4},
		"from selects none":             {flow("out: text", "out: sound"), "from selects no rule"},
		"no to":                         {flow("    to: {call: [acme.shell.run]}\n", ""), "flow has no to"},
		"rule not in table":             {flow("- rule: acme.flow.run\n  flow:", "- rule: acme.flow.none\n  flow:"), "no rule with this id"},
		"source without card":           {flow("out: text", "kind: maker"), "selected rules with no card: acme.make.blob"},
		"same-function with sanitizers": {flow("mode: cross-file", "mode: same-function"), "mode same-function has none"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": c.flow}
			if name == "source without card" {
				files["cards/python/a/x.cards"] = strings.Replace(v4PySources, "- rule: acme.make.blob\n  match: {call: acme.Blob.make}\n", "", 1)
			}
			_, err := Load("", filepath.Join(writeCards(t, files), "cards"), "", Options{MetadataKey: v4Opts})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// A flow card with a key or value this reader does not know is skipped with
// its reason; the rest of the ruleset loads and the scan goes on.
func TestLoadV4SkipsUnknownFlow(t *testing.T) {
	flow := func(old, repl string) string { return strings.Replace(v4PyFlow, old, repl, 1) }
	for name, c := range map[string]struct{ flow, want string }{
		"flow key":          {flow("mode: cross-file", "mode: cross-file\n    via: x"), "unknown keys in flow ['via']"},
		"card key":          {flow("  flow:\n", "  with: []\n  flow:\n"), "unknown keys ['with']"},
		"from key":          {flow("from: {rules:", "from: {read: x, rules:"), "unknown keys in from ['read']"},
		"from call key":     {flow("from: {rules: {out: text}}", "from: {call: [acme.ask], files: x}"), "unknown keys in from ['files']"},
		"from argument key": {flow("from: {rules: {out: text}}", "from: {call: [acme.ask], args: {0: {tainted: x}}}"), "unknown keys in from ['tainted']"},
		"to key":            {flow("    to: {call: [acme.shell.run]}\n", "    to: {call: [acme.shell.run], flows: x}\n"), "unknown keys in to ['flows']"},
		"to argument key":   {flow("    to: {call: [acme.shell.run]}\n", "    to: {any: [{call: [acme.shell.run], args: {0: {quoted: true}}}]}\n"), "unknown keys in to ['quoted']"},
		"sanitizer key":     {flow("sanitizers: {call: [acme.shell.quote]}", "sanitizers: {call: [acme.shell.quote], pure: true}"), "unknown keys in sanitizers ['pure']"},
		"mode value":        {flow("mode: cross-file", "mode: far"), "mode 'far'"},
		"old mode name":     {flow("mode: cross-file", "mode: same-file"), "mode 'same-file'"},
		"regex sanitizer":   {flow("sanitizers: {call: [acme.shell.quote]}", "sanitizers: ['^quote$']"), "sanitizers is not a call pattern"},
	} {
		t.Run(name, func(t *testing.T) {
			files := map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": c.flow}
			a, err := Load("", filepath.Join(writeCards(t, files), "cards"), "", Options{MetadataKey: v4Opts})
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			sk := a.Skipped()
			if len(sk) != 1 || sk[0].File != "python/b/flow.cards" || sk[0].Rule != "acme.flow.run" || !strings.Contains(sk[0].Reason, c.want) {
				t.Fatalf("skipped %+v, want the flow card for %q", sk, c.want)
			}
			if len(a.cards.flows) != 0 || len(a.cards.Cards) == 0 {
				t.Errorf("%d flow cards and %d other cards, want 0 and the others", len(a.cards.flows), len(a.cards.Cards))
			}
		})
	}
}

// mode is optional: cross-file when left out; same-function keeps the flow in
// the source's function.
func TestLoadV4FlowMode(t *testing.T) {
	for name, c := range map[string]struct {
		mode  string
		cross bool
	}{"default": {"", true}, "cross-file": {"\n    mode: cross-file", true}, "same-function": {"\n    mode: same-function", false}} {
		t.Run(name, func(t *testing.T) {
			flow := strings.Replace(v4PyFlow, "    sanitizers: {call: [acme.shell.quote]}\n    mode: cross-file", "   "+c.mode, 1)
			flow = strings.Replace(flow, "to: {call: [acme.shell.run]}\n   \n", "to: {call: [acme.shell.run]}\n", 1)
			files := map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": flow}
			a, err := Load("", filepath.Join(writeCards(t, files), "cards"), "", Options{MetadataKey: v4Opts})
			if err != nil {
				t.Fatal(err)
			}
			if len(a.cards.flows) != 1 || a.cards.flows[0].spec.crossFile != c.cross {
				t.Fatalf("flows %+v, want one with cross-file %v", a.cards.flows, c.cross)
			}
		})
	}
}

// A flow card's to and sanitizers are call patterns on every language: the
// consumers of a site card are refused there, in any form.
func TestLoadV4FlowRefusesConsumers(t *testing.T) {
	consumer := "{via: var, callee_regex: '^run$', arg_pattern: \"$R, ...\", use: $R}"
	for name, c := range map[string]struct{ old, repl, want string }{
		"consumer list": {"    to: {call: [shell.run]}", "    to:\n    - " + consumer, "to is a call pattern, not a list of consumers"},
		"consumer map":  {"    to: {call: [shell.run]}", "    to: " + consumer, "to: via, callee_regex, arg_pattern, use are consumer keys"},
		"in any":        {"    to: {call: [shell.run]}", "    to: {any: [{call: [shell.run]}, " + consumer + "]}", "to: via, callee_regex, arg_pattern, use are consumer keys"},
		"constraints":   {"    to: {call: [shell.run]}", "    to: {call: [shell.run], constraints: []}", "to: constraints are consumer keys"},
	} {
		for _, lang := range []string{"javascript", "python"} {
			t.Run(name+"/"+lang, func(t *testing.T) {
				files := map[string]string{"cards/javascript/a/x.cards": v4JSSources, "cards/javascript/b/flow.cards": strings.Replace(v4JSFlow, c.old, c.repl, 1)}
				if lang == "python" {
					flow := strings.Replace(strings.Replace(v4PyFlow, "{call: [acme.shell.quote]}", "{call: [JSON.parse]}", 1), "    to: {call: [acme.shell.run]}", "    to: {call: [shell.run]}", 1)
					files = map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": strings.Replace(flow, c.old, c.repl, 1)}
				}
				_, err := Load("", filepath.Join(writeCards(t, files), "cards"), "", Options{MetadataKey: v4Opts})
				if err == nil || !strings.Contains(err.Error(), c.want) {
					t.Errorf("err = %v, want %q", err, c.want)
				}
			})
		}
	}
}

// A flow card loads on the languages whose fragments carry value flow
// trees; on any other it is checked, then skipped with a reason naming the
// language, so a ruleset that adds a language still loads.
func TestLoadV4FlowLanguages(t *testing.T) {
	flow := `format: scanoss-cards/4
rules:
  acme.run:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.run
  flow:
    from: {call: [acme.client.ask]}
    to: {call: [acme.shell.run]}
    mode: cross-file
`
	for _, lang := range []string{"python", "javascript", "typescript", "go", "java", "rust", "c", "cpp", "csharp", "ruby"} {
		t.Run(lang, func(t *testing.T) {
			a, err := Load("", filepath.Join(writeCards(t, map[string]string{"cards/" + lang + "/flow.cards": flow}), "cards"), "", Options{MetadataKey: v4Opts})
			if err != nil {
				t.Fatalf("err = %v", err)
			}
			if flowLanguages[lang] {
				if len(a.Skipped()) != 0 || !a.ReadsFlowTrees() {
					t.Errorf("skipped = %v, reads flow trees = %v", a.Skipped(), a.ReadsFlowTrees())
				}
				return
			}
			sk := a.Skipped()
			if want := "flow cards do not run on cards/" + lang; len(sk) != 1 || sk[0].Rule != "acme.run" || !strings.Contains(sk[0].Reason, want) {
				t.Errorf("skipped = %v, want acme.run %q", sk, want)
			}
			if a.ReadsFlowTrees() {
				t.Error("a skipped flow card asks for flow trees")
			}
		})
	}
}

// A flow card of a language this reader cannot run is checked first: a
// broken card is still a load error, and a v3 file still needs format 4.
func TestLoadV4FlowLanguagesChecked(t *testing.T) {
	base := `format: scanoss-cards/4
rules:
  acme.run:
    severity: INFO
    message: m
    meta: {kind: flow}
cards:
- rule: acme.run
  flow:
    from: {call: [acme.client.ask]}
    to: {call: [acme.shell.run]}
`
	for _, c := range []struct{ old, repl, want string }{
		{"    to: {call: [acme.shell.run]}\n", "", "flow has no to"},
		{"    to: {call: [acme.shell.run]}\n", "    to: {call: [acme.shell.run]}\n    mode: same-function\n    sanitizers: {call: [q]}\n", "mode same-function has none"},
		{"from: {call: [acme.client.ask]}", "from: {}", "neither rules nor a call pattern"},
		{"scanoss-cards/4", "scanoss-cards/3", "flow cards need format"},
	} {
		for _, lang := range []string{"go", "java", "rust", "c", "cpp", "csharp", "ruby"} {
			card := strings.Replace(base, c.old, c.repl, 1)
			_, err := Load("", filepath.Join(writeCards(t, map[string]string{"cards/" + lang + "/flow.cards": card}), "cards"), "", Options{MetadataKey: v4Opts})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("%s %q: err = %v, want %q", lang, c.want, err, c.want)
			}
		}
	}
}

// A field of from.rules that lists values selects the rules with any of them.
func TestLoadV4FromRulesList(t *testing.T) {
	for from, want := range map[string]string{
		"{out: [text, blob]}":          "acme.make.blob,acme.make.text",
		"{out: [blob]}":                "acme.make.blob",
		"{out: [text], kind: [maker]}": "acme.make.text",
		"{out: text}":                  "acme.make.text",
	} {
		flow := strings.Replace(v4PyFlow, "from: {rules: {out: text}}", "from: {rules: "+from+"}", 1)
		a, err := Load("", filepath.Join(writeCards(t, map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": flow}), "cards"), "", Options{MetadataKey: v4Opts})
		if err != nil {
			t.Fatalf("%s: %v", from, err)
		}
		var ids []string
		for id := range a.cards.flows[0].sources {
			ids = append(ids, id)
		}
		sort.Strings(ids)
		if got := strings.Join(ids, ","); got != want {
			t.Errorf("%s: sources %s, want %s", from, got, want)
		}
	}
}

// matchFixture matches the cards of testdata dir/lang against its fragment.
func matchFixture(t *testing.T, dir, lang string) []*Finding {
	t.Helper()
	return matchFixtureCards(t, dir, lang, filepath.Join("testdata", dir, lang, "cards"))
}

// matchFixtureCards matches the cards of cardsDir against the fragment of
// testdata dir/lang.
func matchFixtureCards(t *testing.T, dir, lang, cardsDir string) []*Finding {
	t.Helper()
	root := filepath.Join("testdata", dir, lang)
	a, err := Load("", cardsDir, "", Options{MetadataKey: "meta", LanguageOf: func(string) string { return lang }})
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
	return found
}

// A flow starts at the findings of its selected rules, with every condition
// of their cards: a call a card's arguments reject is no source, a card
// matching by method is one, and call cards and site cards mix.
func TestFlowSourcesAreFindings(t *testing.T) {
	for _, c := range []struct{ lang, rule, want string }{
		{"python", "acme.flow.run", "21<-acme.make.sized@app.py:5 map[SIZE:1] {'out': 'text', 'size': '1'}|" +
			"23<-acme.ask.text@app.py:13 map[] {'out': 'text'}|24<-acme.fetch.text@app.py:17 map[] {'out': 'text'}"},
		{"javascript", "acme.js.run", "17<-acme.js.sized@app.js:5 map[S:1] {'out': 'text', 'size': '1'}|19<-acme.js.ask@app.js:13 map[] {'out': 'text'}"},
	} {
		t.Run(c.lang, func(t *testing.T) {
			var got []string
			for _, f := range matchFixture(t, "flow_sources", c.lang) {
				if f.RuleID != c.rule {
					continue
				}
				src := f.Source
				if src == nil {
					t.Fatalf("%s:%d: no source", f.File, f.Line)
				}
				got = append(got, fmt.Sprintf("%d<-%s@%s:%d %v %s", f.Line, src.RuleID, src.File, src.Line, src.Captured, pyRepr(src.Metadata)))
			}
			sort.Strings(got)
			if strings.Join(got, "|") != c.want {
				t.Errorf("flow findings\n%s\nwant\n%s", strings.Join(got, "|"), c.want)
			}
		})
	}
}

// A call-pattern from starts the flow at the calls it matches, across files;
// its sanitizer cuts the second flow. The source has no rule or metadata.
func TestFlowFromCallPattern(t *testing.T) {
	for _, c := range []struct{ lang, sanitizers, main, quoted string }{
		{"python", "    sanitizers: {call: [json.loads]}\n",
			"app.py:7[source:5 return:11 call_arg:11 parameter:6 sink:7] <-ask.py:5 map[Q:\"q\"] map[] {'kind': 'flow', 'q': 'q'}",
			"app.py:7[source:5 return:15 call_arg:15 parameter:6 sink:7] <-ask.py:5 map[Q:\"q\"] map[] {'kind': 'flow', 'q': 'q'}"},
		{"javascript", "    sanitizers: {call: [JSON.parse]}\n",
			"app.js:5[source:4 return:9 call_arg:9 parameter:4 sink:5] <-ask.js:4 map[] map[] {'kind': 'flow'}",
			"app.js:5[source:4 return:13 call_arg:13 parameter:4 sink:5] <-ask.js:4 map[] map[] {'kind': 'flow'}"},
	} {
		t.Run(c.lang, func(t *testing.T) {
			cardsDir := filepath.Join("testdata", "flow_call_source", c.lang, "cards")
			cards, err := os.ReadFile(filepath.Join(cardsDir, "acme", "flow.cards"))
			if err != nil || !strings.Contains(string(cards), c.sanitizers) {
				t.Fatalf("cards: %v", err)
			}
			unsanitized := filepath.Join(writeCards(t, map[string]string{"cards/acme/flow.cards": strings.Replace(string(cards), c.sanitizers, "", 1)}), "cards")
			for _, run := range []struct {
				cards string
				want  []string
			}{{cardsDir, []string{c.main}}, {unsanitized, []string{c.main, c.quoted}}} {
				var got []string
				for _, f := range matchFixtureCards(t, "flow_call_source", c.lang, run.cards) {
					src := f.Source
					if src == nil {
						t.Fatalf("%s:%d: no source", f.File, f.Line)
					}
					if src.RuleID != "" || src.Metadata != nil || src.Constants != nil {
						t.Errorf("source carries rule data: %+v", src)
					}
					var steps []string
					for _, st := range f.Flow {
						steps = append(steps, fmt.Sprintf("%s:%d", st.Kind, st.Line))
					}
					got = append(got, fmt.Sprintf("%s:%d[%s] <-%s:%d %v %v %s", f.File, f.Line, strings.Join(steps, " "),
						src.File, src.Line, src.Captured, src.MetadataFields(), pyRepr(f.Metadata)))
				}
				sort.Strings(got)
				sort.Strings(run.want)
				if fmt.Sprint(got) != fmt.Sprint(run.want) {
					t.Errorf("%s: flow findings\n%s\nwant\n%s", run.cards, got, run.want)
				}
			}
		})
	}
}

// from takes rules or a call pattern: both or neither is a load error.
func TestLoadV4FromCallPatternRefuses(t *testing.T) {
	for name, c := range map[string]struct{ from, want string }{
		"both":    {"from: {rules: {out: text}, call: [acme.ask]}", "from holds rules and a call pattern"},
		"neither": {"from: {}", "from holds neither rules nor a call pattern"},
	} {
		t.Run(name, func(t *testing.T) {
			flow := strings.Replace(v4PyFlow, "from: {rules: {out: text}}", c.from, 1)
			files := map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": flow}
			_, err := Load("", filepath.Join(writeCards(t, files), "cards"), "", Options{MetadataKey: v4Opts})
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("err = %v, want %q", err, c.want)
			}
		})
	}
}

// Only a flow card makes matching read flow
// trees; a flow card the loader skipped does not.
func TestReadsFlowTrees(t *testing.T) {
	skipped := strings.Replace(v4PyFlow, "mode: cross-file", "mode: far", 1)
	for name, c := range map[string]struct {
		files map[string]string
		opts  Options
		want  bool
	}{
		"no flow card":      {map[string]string{"cards/python/a/x.cards": v4PySources}, Options{MetadataKey: v4Opts}, false},
		"flow card":         {map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": v4PyFlow}, Options{MetadataKey: v4Opts}, true},
		"skipped flow card": {map[string]string{"cards/python/a/x.cards": v4PySources, "cards/python/b/flow.cards": skipped}, Options{MetadataKey: v4Opts}, false},
	} {
		t.Run(name, func(t *testing.T) {
			a, err := Load("", filepath.Join(writeCards(t, c.files), "cards"), "", c.opts)
			if err != nil {
				t.Fatal(err)
			}
			if got := a.ReadsFlowTrees(); got != c.want {
				t.Errorf("ReadsFlowTrees = %v, want %v", got, c.want)
			}
		})
	}
}

// A v4 hand card whose patterns hold a key or value this reader does not know
// fails at load, so SkipBadCards leaves it out and the other cards still match.
func TestLoadV4SkipsUnknownHandPatterns(t *testing.T) {
	card := func(old, repl string) string {
		return strings.Replace(strings.Replace(v4PySources, "scanoss-cards/3", "scanoss-cards/4", 1), old, repl, 1)
	}
	blob := "  match: {call: acme.Blob.make}\n"
	for name, c := range map[string]struct{ file, want string }{
		"match key":       {card(blob, "  match: {call: acme.Blob.make, teleport: true}\n"), "unknown call pattern keys ['teleport']"},
		"argument key":    {card(blob, "  match: {call: acme.Blob.make, args: {0: {glob: x}}}\n"), "unknown call pattern keys ['glob']"},
		"first_of key":    {card(blob, "  match: {call: acme.Blob.make}\n  first_of:\n  - args: {0: {glob: x}}\n  - {}\n"), "unknown call pattern keys ['glob']"},
		"with key":        {card(blob, blob+"  with: [{call: acme.Blob.open, teleport: true}]\n"), "unknown call pattern keys ['teleport']"},
		"match value":     {card(blob, "  match: {call: acme.Blob.make, args: {0: {string: [true, 1]}}}\n"), "acme.make.blob"},
		"call value type": {card(blob, "  match: {call: {name: acme.Blob.make}}\n"), "acme.make.blob"},
	} {
		t.Run(name, func(t *testing.T) {
			cards := filepath.Join(writeCards(t, map[string]string{"cards/python/a/x.cards": c.file}), "cards")
			if _, err := Load("", cards, "", Options{MetadataKey: v4Opts}); err == nil {
				t.Fatal("the strict load accepted the card")
			}
			a, err := Load("", cards, "", Options{MetadataKey: v4Opts, SkipBadCards: true})
			if err != nil {
				t.Fatalf("load: %v", err)
			}
			skippedSummary(t, a.Skipped(), [][3]string{{"python/a/x.cards", "acme.make.blob", c.want}})
			var rules []string
			for _, k := range a.cards.Cards {
				rules = append(rules, k.Rule)
			}
			if strings.Join(rules, ",") != "acme.make.text,acme.make.text" {
				t.Errorf("hand cards = %v, want the two acme.make.text cards", rules)
			}
		})
	}
}

// v3 files load hand patterns as before: an unknown pattern key is found by Match.
func TestLoadV3KeepsHandPatternsToMatch(t *testing.T) {
	file := strings.Replace(v4PySources, "  match: {call: acme.Blob.make}\n", "  match: {call: acme.Blob.make, teleport: true}\n", 1)
	cards := filepath.Join(writeCards(t, map[string]string{"cards/python/a/x.cards": file}), "cards")
	a, err := Load("", cards, "", Options{MetadataKey: v4Opts})
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if len(a.Skipped()) != 0 || len(a.cards.Cards) != 3 {
		t.Errorf("skipped %+v and %d hand cards, want none skipped and 3 cards", a.Skipped(), len(a.cards.Cards))
	}
}
