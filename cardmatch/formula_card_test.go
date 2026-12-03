// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// formulaV3 is a v3 card file: rules maps each rule id to its crypto block,
// and cards is the cards: list, as YAML.
func formulaV3(rules map[string]string, cards string) string {
	var b strings.Builder
	b.WriteString("format: scanoss-cards/3\nrules:\n")
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		fmt.Fprintf(&b, "  %s:\n    severity: \"INFO\"\n    message: \"m\"\n    crypto: %s\n", id, rules[id])
	}
	b.WriteString("cards:\n" + cards)
	return b.String()
}

// loadFormula loads a cards directory holding one v3 card file under
// cards/<lang>/.
func loadFormula(t *testing.T, lang, file string) *Assets {
	t.Helper()
	dir := writeCards(t, map[string]string{"cards/" + lang + "/rules.cards": file})
	a, err := Load("", filepath.Join(dir, "cards"), "", Options{})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

// formulaFound is each finding as rule@line and its algorithmName.
func formulaFound(t *testing.T, a *Assets, frag *FragmentJSON) []string {
	t.Helper()
	found, _ := a.mustMatch(t, frag)
	out := make([]string, 0, len(found))
	for _, f := range found {
		name, _ := f.MetadataFields()["algorithmName"].(string)
		out = append(out, fmt.Sprintf("%s@%d %s", f.RuleID, f.Line, name))
	}
	slices.Sort(out)
	return out
}

func checkFormula(t *testing.T, a *Assets, frag *FragmentJSON, want ...string) {
	t.Helper()
	slices.Sort(want)
	if got := formulaFound(t, a, frag); !slices.Equal(got, want) {
		t.Errorf("found\n got %q\nwant %q", got, want)
	}
}

// acmeOldSite is the site card of `acme_old($X)`, as the C compiler writes
// it: the entry a hand card on its rule replaces.
const acmeOldSite = `  site:
    method: "acme_old"
    min_arity: 1
    max_arity: 1
    c: {"call": {"kind": "call", "callee": {"kind": "ident", "name": "acme_old"}, "args": [{"kind": "metavar", "var": "$X"}]}}
    taint: false
`

// A `c:` hand card runs in the C matcher: a call by name with a literal
// argument bound into the metadata through a named group, a constant
// argument written in the pattern, an identifier argument read by a regex,
// and a field store. A call whose argument the formula rejects is not
// reported. The card replaces its rule's site card.
func TestCCardMatchesCalls(t *testing.T) {
	a := loadFormula(t, ecosystemC, formulaV3(map[string]string{
		"acme-group": `{assetType: "algorithm", algorithmName: "$group"}`,
		"acme-kex":   `{assetType: "algorithm", algorithmName: "$K"}`,
		"acme-curve": `{assetType: "algorithm", algorithmName: "$curve"}`,
		"acme-store": `{assetType: "algorithm", algorithmName: "$V"}`,
		"acme-old":   `{assetType: "algorithm", algorithmName: "OLD"}`,
		"acme-site":  `{assetType: "algorithm", algorithmName: "SITE"}`,
	}, `- rule: acme-group
  c:
    patterns:
    - pattern: acme_set_group($CTX, $G)
    - metavariable-regex: {metavariable: $G, regex: '^"(?P<group>[A-Za-z0-9-]+)"$'}
- rule: acme-kex
  c:
    pattern: acme_options_set($S, ACME_OPT_KEX, $K)
- rule: acme-curve
  c:
    patterns:
    - pattern: acme_group_by_curve($N)
    - metavariable-regex: {metavariable: $N, regex: '^ACME_NID_(?P<curve>\w+)$'}
- rule: acme-store
  c:
    pattern: $S->kex = $V
- rule: acme-old
  c:
    pattern: acme_new($X)
- rule: acme-old
`+acmeOldSite+`- rule: acme-site
  site:
    method: "acme_site"
    min_arity: 0
    max_arity: null
    c: {"call": {"kind": "call", "callee": {"kind": "ident", "name": "acme_site"}, "args": [{"kind": "ellipsis"}]}}
    taint: false
`))
	src := []string{
		"void f(ACME_CTX *ctx, ACME_SESSION *s, const char *name) {",
		`    acme_set_group(ctx, "HYBRID768");`,
		"    acme_set_group(ctx, name);",
		`    acme_options_set(s, ACME_OPT_KEX, "kex768");`,
		`    acme_options_set(s, ACME_OPT_CIPHERS, "aes");`,
		"    acme_group_by_curve(ACME_NID_p384);",
		"    acme_group_by_curve(curve);",
		`    s->kex = "kex1024";`,
		"    acme_old(1);",
		"    acme_new(1);",
		"    acme_site();",
		"}",
	}
	frag := cSrcFrag(src,
		cSrcCall{line: 2, text: `acme_set_group(ctx, "HYBRID768")`}, cSrcCall{line: 3, text: "acme_set_group(ctx, name)"},
		cSrcCall{line: 4, text: `acme_options_set(s, ACME_OPT_KEX, "kex768")`},
		cSrcCall{line: 5, text: `acme_options_set(s, ACME_OPT_CIPHERS, "aes")`},
		cSrcCall{line: 6, text: "acme_group_by_curve(ACME_NID_p384)"}, cSrcCall{line: 7, text: "acme_group_by_curve(curve)"},
		cSrcCall{line: 9, text: "acme_old(1)"}, cSrcCall{line: 10, text: "acme_new(1)"}, cSrcCall{line: 11, text: "acme_site()"},
	)
	withCStore(frag, 8)
	checkFormula(t, a, frag,
		"acme-group@2 HYBRID768", "acme-kex@4 kex768", "acme-curve@6 p384", "acme-store@8 kex1024",
		"acme-old@10 OLD", "acme-site@11 SITE")
}

// A `cpp:` hand card reads its formula as C++ (qualified names, a using
// namespace) and runs in the C matcher on a C++ fragment.
func TestCPPCardMatchesQualifiedCalls(t *testing.T) {
	a := loadFormula(t, ecosystemCPP, formulaV3(map[string]string{
		"acme-groups": `{assetType: "algorithm", algorithmName: "$group"}`,
		"acme-old":    `{assetType: "algorithm", algorithmName: "OLD"}`,
	}, `- rule: acme-groups
  cpp:
    patterns:
    - pattern: acme::tls::set_groups($G)
    - metavariable-regex: {metavariable: $G, regex: '^"(?P<group>[A-Za-z0-9-]+)"$'}
- rule: acme-old
  cpp:
    pattern: acme::make_new($X)
- rule: acme-old
`+acmeOldSite))
	src := []string{
		"using namespace acme;",
		"void f(const char *name) {",
		`    acme::tls::set_groups("HYBRID768");`,
		`    tls::set_groups("X448");`,
		"    acme::tls::set_groups(name);",
		`    other::tls::set_groups("X25519");`,
		"    acme_old(1);",
		"    acme::make_new(1);",
		"}",
	}
	frag := cppSrcFrag(src,
		cppSite{line: 3, text: `acme::tls::set_groups("HYBRID768")`}, cppSite{line: 4, text: `tls::set_groups("X448")`},
		cppSite{line: 5, text: "acme::tls::set_groups(name)"}, cppSite{line: 6, text: `other::tls::set_groups("X25519")`},
		cppSite{line: 7, text: "acme_old(1)"}, cppSite{line: 8, text: "acme::make_new(1)"},
	)
	checkFormula(t, a, frag, "acme-groups@3 HYBRID768", "acme-groups@4 X448", "acme-old@8 OLD")
}

// A `javascript:` hand card runs in the node matcher: a written call with a
// literal argument bound into the metadata, a module member call whose
// object literal argument binds a property, and a method on any receiver.
// The card replaces its rule's site card.
func TestJSCardMatchesCalls(t *testing.T) {
	a := loadFormula(t, jsLanguage, formulaV3(map[string]string{
		"acme-ecdh":   `{assetType: "algorithm", algorithmName: "$curve"}`,
		"acme-ctx":    `{assetType: "algorithm", algorithmName: "$C"}`,
		"acme-curve":  `{assetType: "algorithm", algorithmName: "$C"}`,
		"acme-legacy": `{assetType: "algorithm", algorithmName: "LEGACY"}`,
	}, `- rule: acme-ecdh
  javascript:
    patterns:
    - pattern: acme.createKeyAgreement($CURVE)
    - metavariable-regex: {metavariable: $CURVE, regex: '^["''](?P<curve>[A-Za-z0-9-]+)["'']$'}
- rule: acme-ctx
  javascript:
    patterns:
    - pattern-inside: |
        $T = require('acme-tls')
        ...
    - pattern: '$T.createContext({..., curve: $C, ...})'
- rule: acme-curve
  javascript:
    pattern: $X.setCurve($C)
- rule: acme-legacy
  javascript:
    pattern: acme.createLegacy(...)
- rule: acme-legacy
  site:
    callee: {"bind": "written", "path": "acme.createOld"}
    method: "createOld"
    min_arity: 0
    max_arity: null
    taint: false
`))
	frag := nodeFragment(
		call{line: 1, col: 1, key: "src/app.createKeyAgreement", method: "createKeyAgreement", raw: "acme.createKeyAgreement", args: []string{`'p384'`}},
		call{line: 2, col: 1, key: "src/app.createKeyAgreement", method: "createKeyAgreement", raw: "acme.createKeyAgreement", args: []string{"curve"}},
		call{line: 3, col: 1, key: "acme-tls.createContext", method: "createContext", raw: "tls.createContext", args: []string{`{curve: 'HYBRID768', ciphers: 'x'}`}},
		call{line: 4, col: 1, key: "acme-tls.createContext", method: "createContext", raw: "tls.createContext", args: []string{`{ciphers: 'x'}`}},
		call{line: 5, col: 1, key: "src/app.setCurve", method: "setCurve", raw: "ctx.setCurve", args: []string{`'X448'`}},
		call{line: 6, col: 1, key: "src/app.createOld", method: "createOld", raw: "acme.createOld"},
		call{line: 7, col: 1, key: "src/app.createLegacy", method: "createLegacy", raw: "acme.createLegacy"},
	)
	checkFormula(t, a, frag,
		"acme-ecdh@1 p384", "acme-ctx@3 HYBRID768", "acme-curve@5 'X448'", "acme-legacy@7 LEGACY")
}

// A formula hand card replaces its rule's entries compiled from rule YAML
// as well: only the card's pattern is matched.
func TestFormulaCardReplacesCompiledEntries(t *testing.T) {
	dir := writeCards(t, map[string]string{
		"rules/rules.yaml": cRuleYAML(map[string]string{"acme-old": "pattern: acme_old($X)"}),
		"cards/rules.cards": `cards:
- rule: acme-old
  c:
    pattern: acme_new($X)
`,
	})
	frag := cSrcFrag([]string{"acme_old(1);", "acme_new(1);"},
		cSrcCall{line: 1, text: "acme_old(1)"}, cSrcCall{line: 2, text: "acme_new(1)"})
	lines := func(cardsDir string) []string {
		a, err := Load("", cardsDir, filepath.Join(dir, "rules"), Options{})
		if err != nil {
			t.Fatal(err)
		}
		return cFound(matchC(a, newFrag(frag)))
	}
	if got := lines(""); !slices.Equal(got, []string{"acme-old@1:1-12"}) {
		t.Errorf("compiled: %v", got)
	}
	if got := lines(filepath.Join(dir, "cards")); !slices.Equal(got, []string{"acme-old@2:1-12"}) {
		t.Errorf("hand card: %v", got)
	}
}

// A hand card that would match nothing is a load error, never a rule
// silently dropped: a DSL card on a C, C++, JavaScript or Rust rule, a
// formula card of another language's kind, on a taint rule, or that does
// not compile.
func TestFormulaCardErrors(t *testing.T) {
	v3 := func(lang, card string) error {
		dir := writeCards(t, map[string]string{"cards/" + lang + "/rules.cards": formulaV3(
			map[string]string{"acme-r": `{assetType: "algorithm"}`}, "- rule: acme-r\n"+card)})
		_, err := Load("", filepath.Join(dir, "cards"), "", Options{})
		return err
	}
	for _, tc := range []struct{ lang, card, want string }{
		{"c", "  match: {method: acme_f}\n", "the hand-card DSL (match, constant, declaration, store) does not run on rules in cards/c; write a c: or cpp: card"},
		{"cpp", "  constant: {const: ACME_K}\n", "does not run on rules in cards/cpp"},
		{"javascript", "  match: {method: createKeyAgreement}\n", "does not run on rules in cards/javascript; write a javascript: card"},
		{"rust", "  match: {method: new}\n", "does not run on rules in cards/rust; write a rust: card"},
		{"c", "  javascript: {pattern: acme.f()}\n", "javascript card acme-r: acme-r is not a javascript or typescript rule"},
		{"javascript", "  c: {pattern: acme_f()}\n", "c card acme-r: acme-r is not a c or cpp rule"},
		{"java", "  cpp: {pattern: acme_f()}\n", "cpp card acme-r: acme-r is not a c or cpp rule"},
		{"c", "  c: {pattern-regex: acme}\n", "c card acme-r: want one of pattern, patterns, pattern-either"},
		{"c", "  c: {pattern: acme_f()}\n  with: []\n", "bad c card acme-r ['with']"},
		{"c", "  c: {pattern: acme_f()}\n  match: {method: acme_f}\n", "bad card acme-r: a card holds exactly one kind"},
		{"c", "  c: {pattern: acme_f()}\n  cpp: {pattern: acme_f()}\n", "bad card acme-r: a card holds exactly one kind"},
		{"c", "  c: {patterns: [{pattern-not: acme_f()}]}\n", "c card acme-r does not compile"},
	} {
		if err := v3(tc.lang, tc.card); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s %q: err = %v, want %q", tc.lang, tc.card, err, tc.want)
		}
	}
	unknown := writeCards(t, map[string]string{"cards/c/rules.cards": formulaV3(
		map[string]string{"acme-r": `{assetType: "algorithm"}`}, "- rule: acme-missing\n  c: {pattern: acme_f()}\n")})
	if _, err := Load("", filepath.Join(unknown, "cards"), "", Options{}); err == nil ||
		!strings.Contains(err.Error(), "bad card acme-missing: no rule with this id") {
		t.Errorf("unknown rule: err = %v", err)
	}
	dir := writeCards(t, map[string]string{
		"rules/rules.yaml": "rules:\n- id: acme-taint\n  languages: [c]\n  message: m\n  severity: INFO\n  mode: taint\n" +
			"  metadata: {crypto: {assetType: algorithm}}\n  pattern-sources: [{pattern: acme_src()}]\n  pattern-sinks: [{pattern: acme_sink($X)}]\n",
		"cards/c.cards": "cards:\n- rule: acme-taint\n  c: {pattern: acme_f($X)}\n",
	})
	want := "c card acme-taint: a c card replaces a search rule; acme-taint is a taint rule"
	if _, err := Load("", filepath.Join(dir, "cards"), filepath.Join(dir, "rules"), Options{}); err == nil || !strings.Contains(err.Error(), want) {
		t.Errorf("taint: err = %v, want %q", err, want)
	}
}
