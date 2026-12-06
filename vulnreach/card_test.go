// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/reach/vulnreach/affected"
)

func TestLoadGoldenCard(t *testing.T) {
	set, err := LoadDir("testdata/cards")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Invalid) != 0 || len(set.Cards) != 1 {
		t.Fatalf("cards = %d, invalid = %v", len(set.Cards), set.Invalid)
	}
	c := set.Cards[0]
	if c.Advisory != "GHSA-8q59-q68h-6hv4" || c.RuleID != "vuln.GHSA-8q59-q68h-6hv4" || c.PURL != "pkg:pypi/pyyaml" ||
		c.Severity != "HIGH" || len(c.Aliases) != 1 || c.Aliases[0] != "CVE-2020-14343" {
		t.Errorf("identity = %+v", c)
	}
	p := c.Provenance
	if p.Generator != "1.0.0" || p.Model != "qwen/qwen4-35b-a3b" || p.ValidatedAgainst != "pkg:pypi/pyyaml@5.3.1" || p.Partial {
		t.Errorf("provenance = %+v", p)
	}
	if len(c.Targets) != 2 || c.Targets[0] != (Target{Function: "yaml.constructor.(FullConstructor).make_python_instance#2", Role: RoleRootCause}) ||
		c.Targets[1] != (Target{Function: "yaml.(load)#2", Role: RoleTrigger}) {
		t.Errorf("targets = %+v", c.Targets)
	}
	if got := c.Affected.Contains(affected.PyPI, "5.3.1"); got != affected.InRange {
		t.Errorf("5.3.1 = %v", got)
	}
	if got := c.Affected.Contains(affected.PyPI, "5.4"); got != affected.NotAffected {
		t.Errorf("5.4 = %v", got)
	}
	if c.Conditions == nil || len(c.Conditions.Any) != 2 || c.Conditions.Any[0].CallPresent != "yaml.full_load" {
		t.Fatalf("conditions = %+v", c.Conditions)
	}
	av := c.Conditions.Any[1].ArgValue
	if av == nil || av.Target != "yaml.(load)#2" || av.Keyword != "Loader" || av.Index != nil || av.IfAbsent != Met ||
		av.Nonconstant != Undetermined || strings.Join(av.In, ",") != "FullLoader,Loader,UnsafeLoader" {
		t.Errorf("arg_value = %+v", av)
	}
	if set.ForPurl("pkg:pypi/pyyaml")[0] != c || len(set.ForPurl("pkg:pypi/other")) != 0 {
		t.Error("ForPurl")
	}
}

// ruleFile is a card file with one rule whose body is replaced per case.
func ruleFile(id, body string) string {
	return "format: scanoss-cards/3\nrules:\n  " + id + ":\n    severity: HIGH\n    message: m\n" + body + "cards: []\n"
}

const validBody = `    purl: pkg:pypi/acme
    affected: [{introduced: "0", fixed: "1.0"}]
    targets: [{function: "acme.(run)#1", role: trigger}]
    vuln: {id: X-1}
`

func loadOne(t *testing.T, id, body string) (*CardSet, error) {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "cards", "python", "acme", "x.cards")
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(ruleFile(id, body)), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadDir(dir)
}

func TestLoadDirValid(t *testing.T) {
	set, err := loadOne(t, "vuln.X-1", validBody)
	if err != nil || len(set.Cards) != 1 || len(set.Invalid) != 0 {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if set.Cards[0].Conditions != nil || set.Cards[0].Provenance.Partial {
		t.Errorf("card = %+v", set.Cards[0])
	}
}

func TestCardErrors(t *testing.T) {
	cases := []struct {
		name, id, body, want string
	}{
		{"id prefix", "acme.X-1", validBody, "rule id must be vuln."},
		{"no advisory", "vuln.X-1", strings.Replace(validBody, "vuln: {id: X-1}", "vuln: {generator: g}", 1), "vuln.id: the advisory id is required"},
		{"id mismatch", "vuln.X-1", strings.Replace(validBody, "X-1}", "X-2}", 1), `vuln.id: "X-2" does not match`},
		{"no purl", "vuln.X-1", strings.Replace(validBody, "    purl: pkg:pypi/acme\n", "", 1), "purl: the package purl is required"},
		{"versioned purl", "vuln.X-1", strings.Replace(validBody, "pkg:pypi/acme", "pkg:pypi/acme@1.0", 1), "carries a version"},
		{"no affected", "vuln.X-1", strings.Replace(validBody, `    affected: [{introduced: "0", fixed: "1.0"}]`+"\n", "", 1), "affected: want a non-empty list"},
		{"unquoted version", "vuln.X-1", strings.Replace(validBody, `fixed: "1.0"`, `fixed: 1.0`, 1), "affected[0].fixed: want a quoted version string, got a number"},
		{"fixed only", "vuln.X-1", strings.Replace(validBody, `introduced: "0", `, "", 1), "range has no introduced event"},
		{"bad range type", "vuln.X-1", strings.Replace(validBody, `[{introduced`, `[{type: HG, introduced`, 1), `range type "HG"`},
		{"unknown affected key", "vuln.X-1", strings.Replace(validBody, `fixed:`, `until:`, 1), "affected[0].until: unknown key"},
		{"no targets", "vuln.X-1", strings.Replace(validBody, `    targets: [{function: "acme.(run)#1", role: trigger}]`+"\n", "", 1), "targets: at least one target"},
		{"bad role", "vuln.X-1", strings.Replace(validBody, "role: trigger", "role: sink", 1), `targets[0].role: want root_cause or trigger, got "sink"`},
		{"dup target", "vuln.X-1", strings.Replace(validBody, "role: trigger}]", "role: trigger}, {function: \"acme.(run)#1\", role: root_cause}]", 1), "targets[1].function"},
		{"pending", "vuln.X-1", validBody + "    pending: later\n", "pending"},
		{"bad condition", "vuln.X-1", validBody + "    conditions: {maybe: 1}\n", `conditions: unknown condition "maybe"`},
		{"nested condition path", "vuln.X-1", validBody + "    conditions: {all: [{call_present: a.b}, {not: {call_present: 3}}]}\n", "conditions.all[1].not.call_present: want a symbol"},
		{"arg no position", "vuln.X-1", validBody + "    conditions: {arg_value: {target: t, in: [a]}}\n", "at least one of index and keyword"},
		{"arg no values", "vuln.X-1", validBody + "    conditions: {arg_value: {target: t, index: 0}}\n", "at least one of in and not_in"},
		{"arg bad outcome", "vuln.X-1", validBody + "    conditions: {arg_value: {target: t, index: 0, in: [a], if_absent: maybe}}\n", "conditions.arg_value.if_absent"},
		{"arg unknown key", "vuln.X-1", validBody + "    conditions: {arg_value: {target: t, index: 0, in: [a], regex: x}}\n", "conditions.arg_value.regex: unknown key"},
		{"negative index", "vuln.X-1", validBody + "    conditions: {arg_value: {target: t, index: -1, in: [a]}}\n", "index: want a non-negative integer"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			set, err := loadOne(t, tc.id, tc.body)
			if err != nil {
				t.Fatalf("cardmatch refused the file: %v", err)
			}
			if len(set.Cards) != 0 || len(set.Invalid) != 1 {
				t.Fatalf("cards = %d, invalid = %v", len(set.Cards), set.Invalid)
			}
			if got := set.Invalid[0].Error(); !strings.Contains(got, tc.want) || !strings.Contains(got, "x.cards") {
				t.Errorf("error = %q, want it to contain %q", got, tc.want)
			}
		})
	}
}

func TestPartialCardMayHaveNoTargets(t *testing.T) {
	body := strings.Replace(validBody, `    targets: [{function: "acme.(run)#1", role: trigger}]`+"\n", "", 1)
	body = strings.Replace(body, "vuln: {id: X-1}", "vuln: {id: X-1, partial: true}", 1)
	set, err := loadOne(t, "vuln.X-1", body)
	if err != nil || len(set.Cards) != 1 || !set.Cards[0].Provenance.Partial {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
}

func TestGeneratorValidationRecordOnTargets(t *testing.T) {
	old := `    targets: [{function: "acme.(run)#1", role: trigger}]`
	resolved := `    targets: [{function: "acme.(run)#1", role: trigger, as_generated: acme.run, resolution: normalized, resolved: true}]`
	set, err := loadOne(t, "vuln.X-1", strings.Replace(validBody, old, resolved, 1))
	if err != nil {
		t.Fatal(err)
	}
	c := set.Cards[0]
	if c.Provenance.Partial || c.Targets[0].Unresolved || c.Targets[0].AsGenerated != "acme.run" || c.Targets[0].Resolution != "normalized" {
		t.Fatalf("resolved card = %+v", c)
	}

	unresolved := `    targets: [{function: "acme.(run)#1", role: trigger, resolved: false, reason: ambiguous, candidates: ["acme.(run)#1", "acme.(run)#2"]}]`
	set, err = loadOne(t, "vuln.X-1", strings.Replace(validBody, old, unresolved, 1))
	if err != nil {
		t.Fatal(err)
	}
	c = set.Cards[0]
	if !c.Provenance.Partial || !c.Targets[0].Unresolved || c.Targets[0].Reason != "ambiguous" {
		t.Fatalf("an unresolved target must make the card partial: %+v", c)
	}

	set, err = loadOne(t, "vuln.X-1", strings.Replace(validBody, old, `    targets: [{function: "acme.(run)#1", role: trigger, resolved: maybe}]`, 1))
	if err != nil || len(set.Invalid) != 1 || !strings.Contains(set.Invalid[0].Error(), "targets[0].resolved") {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
}

func TestNoSinkCard(t *testing.T) {
	old := `    targets: [{function: "acme.(run)#1", role: trigger}]`
	body := strings.Replace(validBody, old, "    targets: []", 1)
	body = strings.Replace(body, "vuln: {id: X-1}", "vuln: {id: X-1, no_sink: dependency bump}", 1)
	set, err := loadOne(t, "vuln.X-1", body)
	if err != nil || len(set.Cards) != 1 || set.Cards[0].Provenance.NoSink != "dependency bump" {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	withTargets := strings.Replace(validBody, "vuln: {id: X-1}", "vuln: {id: X-1, no_sink: dependency bump}", 1)
	set, err = loadOne(t, "vuln.X-1", withTargets)
	if err != nil || len(set.Invalid) != 1 || !strings.Contains(set.Invalid[0].Error(), "no_sink") {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
}

func TestAffectedForms(t *testing.T) {
	body := strings.Replace(validBody, `[{introduced: "0", fixed: "1.0"}]`,
		`[{introduced: "0", last_affected: "0.5"}, {type: SEMVER, events: [{introduced: "2.0.0"}, {fixed: "2.1.0"}]}, {versions: ["3.0", "3.1"]}]`, 1)
	set, err := loadOne(t, "vuln.X-1", body)
	if err != nil || len(set.Cards) != 1 {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	a := set.Cards[0].Affected
	for v, want := range map[string]affected.Status{"0.4": affected.InRange, "1.0": affected.NotAffected, "2.0.5": affected.InRange, "2.1.0": affected.NotAffected, "3.1": affected.InRange} {
		if got := a.Contains(affected.PyPI, v); got != want {
			t.Errorf("%s = %v, want %v", v, got, want)
		}
	}
}

func TestAdvisoryOfTwoPackages(t *testing.T) {
	dir := t.TempDir()
	write := func(name, rule, purl string) {
		path := filepath.Join(dir, "cards", "python", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		body := strings.Replace(validBody, "pkg:pypi/acme", purl, 1)
		if err := os.WriteFile(path, []byte(ruleFile(rule, body)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("a.cards", "vuln.X-1", "pkg:pypi/acme")
	write("b.cards", "vuln.X-1#b", "pkg:pypi/acme-b")
	write("c.cards", "vuln.X-1#c", "pkg:pypi/acme")
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Cards) != 2 || len(set.Invalid) != 1 || !strings.Contains(set.Invalid[0].Error(), "already defined") {
		t.Fatalf("cards = %d, invalid = %v", len(set.Cards), set.Invalid)
	}
}

func TestRuleIDDefinedTwiceIsRefused(t *testing.T) {
	dir := t.TempDir()
	for _, name := range []string{"a.cards", "b.cards"} {
		path := filepath.Join(dir, "cards", "python", name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(ruleFile("vuln.X-1", validBody)), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := LoadDir(dir); err == nil || !strings.Contains(err.Error(), "defined twice") {
		t.Errorf("err = %v", err)
	}
}
