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

// testFlow is a flow as a flow card will declare it: the call pattern of its
// sources, of its sinks and of its sanitizers (YAML, "" for none), and the
// sink argument the value reaches.
type testFlow struct {
	from, to, sanitizers string
	arg                  int64
}

// yamlPattern parses a YAML call pattern, nil for "".
func yamlPattern(t *testing.T, text string) *OMap {
	t.Helper()
	if text == "" {
		return nil
	}
	v, err := parseYAML([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	m, ok := v.(*OMap)
	if !ok {
		t.Fatalf("%q is not a mapping", text)
	}
	return m
}

// flowFixture matches flows, each reporting rule acme.flow.run, against the
// fragment of testdata/dir/lang.
func flowFixture(t *testing.T, dir, lang string, flows ...testFlow) []*Finding {
	t.Helper()
	return flowFragment(t, filepath.Join("testdata", dir, lang, "fragment.json"), lang, flows...)
}

// flowFragment matches flows against the fragment at path, of language lang.
func flowFragment(t *testing.T, path, lang string, flows ...testFlow) []*Finding {
	t.Helper()
	cards := writeCards(t, map[string]string{"cards/none.cards": "format: scanoss-cards/3\nrules: {}\ncards: []\n"})
	a, err := Load("", filepath.Join(cards, "cards"), "", Options{MetadataKey: "meta", LanguageOf: func(string) string { return lang }})
	if err != nil {
		t.Fatal(err)
	}
	a.cards.flowTargets = map[*OMap]flowSpec{}
	for _, f := range flows {
		fc := &flowCard{rule: "acme.flow.run", from: yamlPattern(t, f.from), spec: flowSpec{crossFile: true}}
		if san := yamlPattern(t, f.sanitizers); san != nil {
			fc.spec.sanitizers = san
		}
		fc.target = omap("arg", f.arg, "to", yamlPattern(t, f.to))
		fc.card = &Card{Raw: omap("rule", fc.rule), Rule: fc.rule, Match: omap("flows_to", fc.target), Metadata: omap("kind", "flow"), File: "flow.cards"}
		a.cards.flows = append(a.cards.flows, fc)
		a.cards.flowTargets[fc.target] = fc.spec
	}
	data, err := os.ReadFile(path)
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

// flowSteps is a finding as its sink and its flow's steps, by line.
func flowSteps(f *Finding) string {
	steps := make([]string, 0, len(f.Flow))
	for _, st := range f.Flow {
		steps = append(steps, fmt.Sprintf("%s:%d", st.Kind, st.Line))
	}
	trunc := ""
	if f.FlowTruncated {
		trunc = " truncated"
	}
	return fmt.Sprintf("%s:%d[%s]%s", f.File, f.Line, strings.Join(steps, " "), trunc)
}

// flowsOf is the sorted flowSteps of found.
func flowsOf(found []*Finding) []string {
	out := make([]string, 0, len(found))
	for _, f := range found {
		out = append(out, flowSteps(f))
	}
	sort.Strings(out)
	return out
}

// A flow crosses functions and files: through locals, returns (a three-hop
// chain), parameters, class methods, a dict key, concatenation, a list it is
// stored in and standard-library pass-through. It does not report a
// constant, a value under another dict key or passed as another argument
// (by position or keyword), nor the sink of never(), which no source
// reaches. alias() (a function called through a local alias) and by_name()
// (a function read with getattr) are misses: their calls have no callee.
func TestCrossFlowWalk(t *testing.T) {
	got := flowsOf(flowFixture(t, "crossflow_walk", "python", testFlow{from: "{call: acme.client.make}", to: "{call: [acme.shell.run]}"}))
	want := []string{
		"app/main.py:12[source:5 return:11 sink:12]",                              // local
		"app/main.py:16[source:5 return:16 sink:16]",                              // inline
		"app/main.py:20[source:5 return:9 return:13 return:17 return:20 sink:20]", // chain
		"app/main.py:32[source:5 return:22 return:32 sink:32]",                    // method_result
		"app/main.py:37[source:5 return:36 sink:37]",                              // in_dict
		"app/main.py:41[source:5 return:41 sink:41]",                              // concat
		"app/main.py:47[source:5 return:46 sink:47]",                              // stored
		"app/main.py:51[source:5 return:51 sink:51]",                              // converted
		"app/main.py:55[source:5 return:55 sink:55]",                              // parsed
		"app/sinks.py:14[source:5 return:28 call_arg:28 parameter:13 sink:14]",    // method
		"app/sinks.py:5[source:5 return:24 call_arg:24 parameter:4 sink:5]",       // parameter
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("flows\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}
