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
