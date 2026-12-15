// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"os"
	"path/filepath"
	"reflect"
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
		{"empty file", "vuln.X-1", strings.Replace(validBody, "role: trigger}", `role: trigger, file: ""}`, 1), "targets[0].file: want a file path"},
		{"file not a string", "vuln.X-1", strings.Replace(validBody, "role: trigger}", "role: trigger, file: [a]}", 1), "targets[0].file: want a file path"},
		{"dup native target", "vuln.X-1", strings.Replace(validBody, "role: trigger}]", "role: trigger, file: a.c}, {function: \"acme.(run)#1\", file: a.c, role: root_cause}]", 1), "targets[1].function"},
		{"empty versions", "vuln.X-1", validBody + "    versions: []\n", "versions: want at least one version"},
		{"affected versions not strings", "vuln.X-1", strings.Replace(validBody, `[{introduced: "0", fixed: "1.0"}]`, `[{versions: ["1.9", 1.10]}]`, 1), "affected[0].versions[1]: want a quoted version string, got a number"},
		{"versions not strings", "vuln.X-1", validBody + "    versions: [\"1.0\", 1.10]\n", "versions[1]: want a quoted version string, got a number"},
		{"git range no repo", "vuln.X-1", strings.Replace(validBody, "vuln: {id: X-1}", "vuln: {id: X-1, git_ranges: [{fixed: abc}]}", 1), "vuln.git_ranges[0].repo: the repository is required"},
		{"git range repo list", "vuln.X-1", strings.Replace(validBody, "vuln: {id: X-1}", "vuln: {id: X-1, git_ranges: [{repo: [a, b]}]}", 1), "vuln.git_ranges[0].repo: want a string"},
		{"git range event not a string", "vuln.X-1", strings.Replace(validBody, "vuln: {id: X-1}", "vuln: {id: X-1, git_ranges: [{repo: r, fixed: [{a: b}]}]}", 1), "vuln.git_ranges[0].fixed: want a string or a list of strings"},
		{"git range unknown key", "vuln.X-1", strings.Replace(validBody, "vuln: {id: X-1}", "vuln: {id: X-1, git_ranges: [{repo: r, until: abc}]}", 1), "vuln.git_ranges[0].until: unknown key"},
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

// A C card names a pkg:github component, its affected versions in SCANOSS
// spelling with the universe they were classified from, and targets by link
// name and upstream file.
func TestLoadNativeCard(t *testing.T) {
	set, err := LoadDir("testdata/native-cards")
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Invalid) != 0 || len(set.Cards) != 1 {
		t.Fatalf("cards = %d, invalid = %v", len(set.Cards), set.Invalid)
	}
	c := set.Cards[0]
	if c.Advisory != "CVE-2021-3520" || c.PURL != "pkg:github/lz4/lz4" || c.Severity != "CRITICAL" {
		t.Errorf("identity = %+v", c)
	}
	want := []Target{
		{Function: "LZ4_decompress_generic", File: "lib/lz4.c", Role: RoleRootCause},
		{Function: "LZ4_decompress_safe", File: "lib/lz4.c", Role: RoleTrigger},
	}
	if len(c.Targets) != len(want) || c.Targets[0] != want[0] || c.Targets[1] != want[1] {
		t.Errorf("targets = %+v", c.Targets)
	}
	if len(c.Provenance.GitRanges) != 1 || !reflect.DeepEqual(c.Provenance.GitRanges[0], GitRange{Repo: "github.com/lz4/lz4", Introduced: []string{"641b453"}, Fixed: []string{"5ff8396"}}) {
		t.Errorf("git ranges = %+v", c.Provenance.GitRanges)
	}
	eco := ecosystemOf(c.PURL)
	if eco != affected.GitHub {
		t.Fatalf("ecosystem of %s = %q", c.PURL, eco)
	}
	for version, status := range map[string]affected.Status{
		"1.9.3": affected.InRange, "1.9.2": affected.InRange, "1.9.4": affected.NotAffected,
		"1.8.2": affected.NotAffected, "1.10.0": affected.Unknown,
	} {
		if got := c.Affected.Contains(eco, version); got != status {
			t.Errorf("%s = %v, want %v", version, got, status)
		}
	}
	in, unknown, out := CardsAffecting(set.Cards, eco, "1.10.0")
	if len(in) != 0 || len(unknown) != 1 || len(out) != 0 {
		t.Errorf("1.10.0: in %d, unknown %d, out %d; an unclassified version is unknown", len(in), len(unknown), len(out))
	}
}

// One cards directory holds the ecosystems side by side: a C card under
// cards/c/github and a Python one load together.
func TestLoadDirMixedLanguages(t *testing.T) {
	dir := t.TempDir()
	for _, f := range []struct{ from, to string }{
		{"testdata/native-cards/c/github/lz4/lz4/CVE-2021-3520.cards", "cards/c/github/lz4/lz4/CVE-2021-3520.cards"},
		{"testdata/cards/python/pyyaml/GHSA-8q59-q68h-6hv4.cards", "cards/python/pypi/pyyaml/GHSA-8q59-q68h-6hv4.cards"},
	} {
		data, err := os.ReadFile(f.from)
		if err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, f.to)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Invalid) != 0 || len(set.Cards) != 2 {
		t.Fatalf("cards = %d, invalid = %v", len(set.Cards), set.Invalid)
	}
	if len(set.ForPurl("pkg:github/lz4/lz4")) != 1 || len(set.ForPurl("pkg:pypi/pyyaml")) != 1 {
		t.Error("ForPurl")
	}
	// A third, unrelated language must not prevent both selected trees loading.
	other := filepath.Join(dir, "cards", "java", "maven")
	if err := os.MkdirAll(other, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(other, "broken.cards"), []byte("rules: ["), 0o600); err != nil {
		t.Fatal(err)
	}
	mixed, err := LoadDirForLanguages(dir, []string{"c", "cpp", "python"})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(set.Cards, mixed.Cards) || len(mixed.Invalid) != 0 {
		t.Fatal("mixed selection changed card contents or order")
	}
	python, err := LoadDirForLanguages(dir, []string{"python"})
	if err != nil || len(python.Cards) != 1 || python.Cards[0].PURL != "pkg:pypi/pyyaml" {
		t.Fatalf("expected only the Python card, error %v", err)
	}

}

func TestNativeTargetsOfOneNameInTwoFiles(t *testing.T) {
	body := strings.Replace(validBody, `    targets: [{function: "acme.(run)#1", role: trigger}]`,
		`    targets: [{function: helper, file: lib/a.c, role: root_cause}, {function: helper, file: lib/b.c, role: root_cause}]`, 1)
	set, err := loadOne(t, "vuln.X-1", body)
	if err != nil || len(set.Cards) != 1 {
		t.Fatalf("set = %+v, err = %v", set, err)
	}
	if ts := set.Cards[0].Targets; len(ts) != 2 || ts[0].File != "lib/a.c" || ts[1].File != "lib/b.c" {
		t.Errorf("targets = %+v", ts)
	}
}

// The vuln_rules generator writes every event of a git range as a list (a
// merged OSV range can carry several introduced commits): such a card is
// valid.
func TestCardGitRangesAsLists(t *testing.T) {
	body := strings.Replace(validBody, "vuln: {id: X-1}",
		`vuln: {id: X-1, git_ranges: [{repo: github.com/o/r, introduced: ["0", abc], fixed: [def]}]}`, 1)
	set, err := loadOne(t, "vuln.X-1", body)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Invalid) != 0 || len(set.Cards) != 1 {
		t.Fatalf("cards = %d, invalid = %v", len(set.Cards), set.Invalid)
	}
	want := GitRange{Repo: "github.com/o/r", Introduced: []string{"0", "abc"}, Fixed: []string{"def"}}
	if got := set.Cards[0].Provenance.GitRanges; len(got) != 1 || !reflect.DeepEqual(got[0], want) {
		t.Errorf("git ranges = %+v", got)
	}
}

func TestLanguageSelection(t *testing.T) {
	data, err := os.ReadFile("testdata/cards/python/pyyaml/GHSA-8q59-q68h-6hv4.cards")
	if err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"", "cards/"} {
		dir := t.TempDir()
		write := func(rel string, b []byte) {
			t.Helper()
			path := filepath.Join(dir, prefix+rel)
			if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
		}
		write("python/pypi/pyyaml/rule.cards", data)
		// Even when all language trees would be pruned, validate the full set.
		set, err := LoadDirForLanguages(dir, []string{"go"})
		if err != nil || len(set.Cards) != 1 {
			t.Fatalf("empty selection: %v", err)
		}
		write("go/golang/example/broken.cards", []byte("rules: ["))
		set, err = LoadDirForLanguages(dir, []string{"python"})
		if err != nil || len(set.ForPurl("pkg:pypi/pyyaml")) != 1 {
			t.Fatalf("python: %v", err)
		}
		if _, err = LoadDirForLanguages(dir, []string{"python", "go"}); err == nil {
			t.Fatal("ignored malformed selected card")
		}
		if _, err = LoadDir(dir); err == nil {
			t.Fatal("unfiltered loader skipped a card")
		}
	}
}

func TestLanguageSelectionKeepsUnknownLayouts(t *testing.T) {
	for _, rel := range []string{"loose.cards", "future/new/rule.cards", "go/other/rule.cards", "nested/go/golang/rule.cards"} {
		dir := t.TempDir()
		for _, name := range []string{"python/pypi/valid.cards", rel} {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0750); err != nil {
				t.Fatal(err)
			}
			data, err := os.ReadFile("testdata/cards/python/pyyaml/GHSA-8q59-q68h-6hv4.cards")
			if err != nil {
				t.Fatal(err)
			}
			if name == rel {
				data = []byte("rules: [")
			}
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := LoadDirForLanguages(dir, []string{"python"}); err == nil {
			t.Errorf("ignored %s", rel)
		}
	}
}
