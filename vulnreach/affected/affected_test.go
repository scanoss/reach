// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import (
	"encoding/json"
	"testing"
)

func TestCompare(t *testing.T) {
	// Each row is ordered: a < b, and the reverse holds.
	cases := []struct {
		eco  Ecosystem
		less []string // strictly ascending
	}{
		{Go, []string{"v0.0.0-20230101000000-abcdef123456", "v0.0.0-20230201000000-abcdef123456", "v0.0.1", "v1.0.0-rc.1", "v1.0.0", "v1.0.1", "v1.10.0", "v2.0.0+incompatible"}},
		{Go, []string{"v1.2.3-0.20230101000000-aaaaaaaaaaaa", "v1.2.3"}},
		{Go, []string{"v0.0.0-00010101000000-000000000000", "v0.0.0-20200101000000-aaaaaaaaaaaa"}},
		{NPM, []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.1", "2.0.0"}},
		{Crates, []string{"0.1.0", "0.1.1-rc.1", "0.1.1", "0.2.0", "1.0.0-alpha", "1.0.0"}},
		{PyPI, []string{"1.0.dev1", "1.0a1", "1.0a2", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1.1.dev1", "1.1", "2.0", "1!0.5"}},
		{PyPI, []string{"5.3.1", "5.4", "5.4.1", "5.10"}},
		{PyPI, []string{"1.0.0rc1", "1.0.0"}},
		{PyPI, []string{"1.0+abc", "1.0+abd", "1.0+1"}[:2]},
		{Maven, []string{"1.0-alpha-1", "1.0-beta-1", "1.0-milestone-1", "1.0-rc-1", "1.0-SNAPSHOT", "1.0", "1.0-sp-1", "1.0.1", "1.1", "2"}},
		{Maven, []string{"1.0-SNAPSHOT", "1", "1.0.0.1"}},
		{Maven, []string{"2.9.9", "2.10.0"}},
		{Maven, []string{"1.0-1", "1.1"}},
		{Maven, []string{"1.0a1", "1.0b1", "1.0"}},
		{RubyGems, []string{"1.0.0.a", "1.0.0.alpha.1", "1.0.0.b", "1.0.0-alpha.1", "1.0.0.rc1", "1.0.0.rc2", "1.0.0", "1.0.1", "1.10.0", "2.0.0"}},
		{RubyGems, []string{"1.0.a.0.b", "1.0.a", "1.0.0.a.1", "1.0"}},
		{NuGet, []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-rc.1", "1.0.0", "1.0.0.1", "1.0.1", "1.10.0", "2.0.0"}},
	}
	for _, tc := range cases {
		cmp, _ := comparatorFor(tc.eco)
		for i := 0; i+1 < len(tc.less); i++ {
			a, b := tc.less[i], tc.less[i+1]
			if c, err := cmp(a, b); err != nil || c >= 0 {
				t.Errorf("%s: %s < %s: got %d, %v", tc.eco, a, b, c, err)
			}
			if c, err := cmp(b, a); err != nil || c <= 0 {
				t.Errorf("%s: %s > %s: got %d, %v", tc.eco, b, a, c, err)
			}
		}
	}
}

func TestCompareEqual(t *testing.T) {
	for _, tc := range []struct {
		eco  Ecosystem
		a, b string
	}{
		{Go, "v1.2.3", "1.2.3"},
		{Go, "v1.2.3+incompatible", "v1.2.3"},
		{PyPI, "1.0", "1.0.0"},
		{PyPI, "1.0rc1", "1.0c1"},
		{PyPI, "1.0-1", "1.0.post1"},
		{Maven, "1", "1.0.0"},
		{Maven, "1.0", "1.0-ga"},
		{Maven, "1.0-final", "1"},
		{Maven, "1.0-cr1", "1.0-rc1"},
		{RubyGems, "1.0", "1.0.0"},
		{RubyGems, "1.0.0.a", "1.a"},
		{RubyGems, "1.0.0-alpha.1", "1.0.0.pre.alpha.1"},
		{NuGet, "1.0", "1.0.0"},
		{NuGet, "1.0.0", "1.0.0.0"},
		{NuGet, "1.0.0-Beta.1", "1.0.0-beta.1"},
		{NuGet, "1.0.0+build.1", "1.0.0+build.2"},
	} {
		cmp, _ := comparatorFor(tc.eco)
		if c, err := cmp(tc.a, tc.b); err != nil || c != 0 {
			t.Errorf("%s: %s == %s: got %d, %v", tc.eco, tc.a, tc.b, c, err)
		}
	}
}

func TestCompareRejectsMalformed(t *testing.T) {
	for _, tc := range []struct {
		eco Ecosystem
		v   string
	}{{NPM, "not.a.version"}, {Go, ""}, {PyPI, "1.0-foo"}, {PyPI, "abc"}, {Maven, ""}, {RubyGems, ""}, {RubyGems, "v1.0.0"}, {RubyGems, "1.0..0"}, {NuGet, ""}, {NuGet, "1.2.3.4.5"}, {NuGet, "1.0.0-"}, {NuGet, "1.0.0+"}} {
		cmp, _ := comparatorFor(tc.eco)
		if _, err := cmp(tc.v, "1.0.0"); err == nil {
			t.Errorf("%s: %q parsed", tc.eco, tc.v)
		}
	}
}

func ev(kv ...string) []Event {
	var out []Event
	for i := 0; i < len(kv); i += 2 {
		var e Event
		switch kv[i] {
		case "introduced":
			e.Introduced = kv[i+1]
		case "fixed":
			e.Fixed = kv[i+1]
		case "last_affected":
			e.LastAffected = kv[i+1]
		case "limit":
			e.Limit = kv[i+1]
		}
		out = append(out, e)
	}
	return out
}

func TestContains(t *testing.T) {
	rng := func(typ string, kv ...string) Range { return Range{Type: typ, Events: ev(kv...)} }
	cases := []struct {
		name    string
		eco     Ecosystem
		a       Affected
		version string
		want    Status
	}{
		{"pyyaml below fix", PyPI, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "5.4")}}, "5.3.1", InRange},
		{"pyyaml at fix", PyPI, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "5.4")}}, "5.4", NotAffected},
		{"pyyaml above fix", PyPI, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "5.4")}}, "6.0.1", NotAffected},
		{"pyyaml pre-release of fix", PyPI, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "5.4")}}, "5.4b1", InRange},
		{"introduced boundary", NPM, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "1.2.0", "fixed", "1.2.5")}}, "1.2.0", InRange},
		{"before introduced", NPM, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "1.2.0", "fixed", "1.2.5")}}, "1.1.9", NotAffected},
		{"last_affected inclusive", Crates, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "0", "last_affected", "0.4.2")}}, "0.4.2", InRange},
		{"last_affected exceeded", Crates, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "0", "last_affected", "0.4.2")}}, "0.4.3", NotAffected},
		{"open ended", Go, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "1.5.0")}}, "v9.9.9", InRange},
		{"go pseudo-version below fix", Go, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "0", "fixed", "1.0.1")}}, "v0.0.0-20230101000000-abcdef123456", InRange},
		{"two intervals, gap", NPM, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "1.0.0", "fixed", "1.1.0", "introduced", "2.0.0", "fixed", "2.1.0")}}, "1.5.0", NotAffected},
		{"two intervals, second", NPM, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "1.0.0", "fixed", "1.1.0", "introduced", "2.0.0", "fixed", "2.1.0")}}, "2.0.5", InRange},
		{"events out of order", NPM, Affected{Ranges: []Range{rng(TypeSemver, "fixed", "1.1.0", "introduced", "0")}}, "1.0.5", InRange},
		{"limit", NPM, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "0", "limit", "3.0.0")}}, "3.0.0", NotAffected},
		{"maven range", Maven, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "2.0", "fixed", "2.15.0")}}, "2.14.1", InRange},
		{"maven fixed", Maven, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "2.0", "fixed", "2.15.0")}}, "2.15.0", NotAffected},
		{"maven rc of fix is below", Maven, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "2.15.0")}}, "2.15.0-rc1", InRange},
		{"rubygems range below fix", RubyGems, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "7.0.0", "fixed", "7.1.3.2")}}, "7.1.3.1", InRange},
		{"rubygems at fix", RubyGems, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "7.0.0", "fixed", "7.1.3.2")}}, "7.1.3.2", NotAffected},
		{"rubygems pre of fix is below", RubyGems, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "7.2.0")}}, "7.2.0.rc1", InRange},
		{"nuget range below fix", NuGet, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "13.0.1")}}, "13.0.0.1", InRange},
		{"nuget at fix", NuGet, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "13.0.1")}}, "13.0.1", NotAffected},
		{"nuget preview of fix is below", NuGet, Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0", "fixed", "8.0.0")}}, "8.0.0-preview.7", InRange},
		{"git is unknown", Go, Affected{Ranges: []Range{rng(TypeGit, "introduced", "0", "fixed", "abc")}}, "v1.0.0", Unknown},
		{"git plus listed version", Go, Affected{Ranges: []Range{rng(TypeGit, "introduced", "0")}, Versions: []string{"v1.0.0"}}, "v1.0.0", InRange},
		{"git plus other version stays unknown", Go, Affected{Ranges: []Range{rng(TypeGit, "introduced", "0")}, Versions: []string{"v1.0.0"}}, "v1.0.1", Unknown},
		{"git does not hide a semver hit", Go, Affected{Ranges: []Range{rng(TypeGit, "introduced", "0"), rng(TypeSemver, "introduced", "0", "fixed", "2.0.0")}}, "v1.0.1", InRange},
		{"only listed versions, hit", NPM, Affected{Versions: []string{"1.0.0", "1.0.1"}}, "1.0.1", InRange},
		{"only listed versions, miss", NPM, Affected{Versions: []string{"1.0.0", "1.0.1"}}, "1.0.2", NotAffected},
		{"listed with equivalent spelling", PyPI, Affected{Versions: []string{"1.0"}}, "1.0.0", InRange},
		{"malformed version", NPM, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "0", "fixed", "1.0.0")}}, "banana", Unknown},
		{"malformed event", NPM, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "0", "fixed", "banana")}}, "0.5.0", Unknown},
		{"no information", NPM, Affected{}, "1.0.0", Unknown},
		{"unsupported ecosystem", Ecosystem("Hex"), Affected{Ranges: []Range{rng(TypeEcosystem, "introduced", "0")}}, "1.0.0", Unknown},
		{"semver type wins over pypi ordering", PyPI, Affected{Ranges: []Range{rng(TypeSemver, "introduced", "0", "fixed", "1.0.0")}}, "0.9.0", InRange},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.a.Contains(tc.eco, tc.version); got != tc.want {
				t.Errorf("Contains(%s, %q) = %v, want %v", tc.eco, tc.version, got, tc.want)
			}
		})
	}
}

func TestRangeValidate(t *testing.T) {
	for name, tc := range map[string]struct {
		r  Range
		ok bool
	}{
		"fine":          {Range{Type: TypeSemver, Events: ev("introduced", "0", "fixed", "1.0.0")}, true},
		"bad type":      {Range{Type: "OTHER", Events: ev("introduced", "0")}, false},
		"no events":     {Range{Type: TypeSemver}, false},
		"no introduced": {Range{Type: TypeSemver, Events: ev("fixed", "1.0.0")}, false},
		"two in one":    {Range{Type: TypeSemver, Events: []Event{{Introduced: "0", Fixed: "1"}}}, false},
		"empty event":   {Range{Type: TypeSemver, Events: []Event{{}}}, false},
		"git is valid":  {Range{Type: TypeGit, Events: ev("introduced", "0")}, true},
	} {
		if err := tc.r.Validate(); (err == nil) != tc.ok {
			t.Errorf("%s: Validate() = %v", name, err)
		}
	}
}

func TestOSVJSON(t *testing.T) {
	const doc = `{"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"5.4"}]}],"versions":["5.3"]}`
	var a Affected
	if err := json.Unmarshal([]byte(doc), &a); err != nil {
		t.Fatal(err)
	}
	if got := a.Contains(PyPI, "5.3.1"); got != InRange {
		t.Errorf("5.3.1 = %v", got)
	}
	if got := a.Contains(PyPI, "5.4"); got != NotAffected {
		t.Errorf("5.4 = %v", got)
	}
}

func TestParseEcosystem(t *testing.T) {
	for in, want := range map[string]Ecosystem{
		"golang": Go, "Go": Go, "pypi": PyPI, "PyPI": PyPI,
		"cargo": Crates, "crates.io": Crates, "maven": Maven, "npm": NPM,
		"gem": RubyGems, "RubyGems": RubyGems, "ruby": RubyGems,
		"nuget": NuGet, "NuGet": NuGet, "csharp": NuGet,
	} {
		if got, ok := ParseEcosystem(in); !ok || got != want {
			t.Errorf("ParseEcosystem(%q) = %q, %v", in, got, ok)
		}
	}
	if _, ok := ParseEcosystem("hex"); ok {
		t.Error("hex parsed")
	}
}

func TestParseEcosystemGitHub(t *testing.T) {
	for _, name := range []string{"github", "GitHub", " github "} {
		if eco, ok := ParseEcosystem(name); !ok || eco != GitHub {
			t.Errorf("ParseEcosystem(%q) = %q, %v", name, eco, ok)
		}
	}
}

// A GitHub advisory names its affected versions one by one, as point ranges
// in SCANOSS spelling, and the universe it classified. A version is affected
// when named, not affected when classified and not named, and unknown when
// never classified: a SCANOSS version newer than the card must not read safe.
func TestContainsGitHubEnumerated(t *testing.T) {
	point := func(v string) Range {
		return Range{Type: TypeEcosystem, Events: []Event{{Introduced: v}, {LastAffected: v}}}
	}
	lz4 := Affected{
		Ranges:   []Range{point("1.9.3"), point("1.9.2")},
		Versions: []string{"0774d05"},
		Universe: []string{"1.8.2", "1.9.0", "1.9.1", "1.9.2", "1.9.3", "1.9.4", "1.10.0", "0774d05", "8301a21"},
	}
	for _, tc := range []struct {
		version string
		want    Status
	}{
		{"1.9.3", InRange},
		{" 1.9.2 ", InRange},
		{"0774d05", InRange},
		{"1.9.4", NotAffected},
		{"1.8.2", NotAffected},
		{"8301a21", NotAffected},
		{"1.10.1", Unknown}, // newer than the card: never classified
		{"v1.9.3", Unknown}, // not the SCANOSS spelling
		{"", Unknown},
	} {
		if got := lz4.Contains(GitHub, tc.version); got != tc.want {
			t.Errorf("Contains(GitHub, %q) = %v, want %v", tc.version, got, tc.want)
		}
	}

	// Without a universe nothing is provably not affected.
	noUniverse := Affected{Ranges: []Range{point("1.9.3")}}
	if got := noUniverse.Contains(GitHub, "1.9.4"); got != Unknown {
		t.Errorf("no universe: 1.9.4 = %v, want unknown", got)
	}
	if got := noUniverse.Contains(GitHub, "1.9.3"); got != InRange {
		t.Errorf("no universe: 1.9.3 = %v, want affected", got)
	}

	// An interval cannot be read without an ordering: a classified version
	// it might hold is unknown, not not-affected.
	interval := Affected{
		Ranges:   []Range{{Type: TypeEcosystem, Events: []Event{{Introduced: "1.9.0"}, {Fixed: "1.9.4"}}}},
		Universe: []string{"1.9.2", "1.9.4"},
	}
	if got := interval.Contains(GitHub, "1.9.2"); got != Unknown {
		t.Errorf("interval: 1.9.2 = %v, want unknown", got)
	}
	git := Affected{
		Ranges:   []Range{{Type: TypeGit, Events: []Event{{Introduced: "641b453"}, {Fixed: "5ff8396"}}}},
		Universe: []string{"1.9.2"},
	}
	if got := git.Contains(GitHub, "1.9.2"); got != Unknown {
		t.Errorf("GIT range: 1.9.2 = %v, want unknown", got)
	}
}

// The universe is read only for GitHub: an ordered ecosystem keeps deciding by
// its ranges.
func TestContainsOrderedIgnoresUniverse(t *testing.T) {
	a := Affected{
		Ranges:   []Range{{Type: TypeEcosystem, Events: []Event{{Introduced: "0"}, {Fixed: "1.0.0"}}}},
		Universe: []string{"0.5.0"},
	}
	if got := a.Contains(NPM, "2.0.0"); got != NotAffected {
		t.Errorf("npm 2.0.0 = %v, want not affected", got)
	}
	if got := a.Contains(NPM, "0.5.0"); got != InRange {
		t.Errorf("npm 0.5.0 = %v, want affected", got)
	}
}
