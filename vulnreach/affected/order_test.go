// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import "testing"

func TestCompareExported(t *testing.T) {
	for _, tc := range []struct {
		eco  Ecosystem
		a, b string
		want int
	}{
		{PyPI, "1.10", "1.9", 1},
		{PyPI, "2.0rc1", "2.0", -1},
		{PyPI, "1.0", "1.0.0", 0},
		{NPM, "1.0.0-beta.11", "1.0.0-beta.2", 1},
		{Go, "v1.2.3", "1.2.3", 0},
		{Maven, "2.10.0", "2.9.9", 1},
		{Maven, "1.0-SNAPSHOT", "1.0", -1},
		{RubyGems, "7.1.3.2", "7.1.3.1", 1},
		{RubyGems, "7.2.0.beta1", "7.2.0", -1},
		{NuGet, "13.0.3", "13.0.1", 1},
		{NuGet, "8.0.0-preview.7", "8.0.0", -1},
	} {
		got, err := Compare(tc.eco, tc.a, tc.b)
		if err != nil || got != tc.want {
			t.Errorf("Compare(%s, %s, %s) = %d, %v; want %d", tc.eco, tc.a, tc.b, got, err, tc.want)
		}
	}
	if _, err := Compare(GitHub, "v1", "v2"); err == nil {
		t.Error("Compare(GitHub) succeeded; GitHub versions have no ordering")
	}
	if _, err := Compare(PyPI, "not a version!", "1.0"); err == nil {
		t.Error("Compare(PyPI, malformed) succeeded")
	}
}

func TestPrerelease(t *testing.T) {
	for _, tc := range []struct {
		eco     Ecosystem
		version string
		want    bool
	}{
		{PyPI, "1.0", false},
		{PyPI, "1.0.post1", false},
		{PyPI, "1.0+local", false},
		{PyPI, "1.0a1", true},
		{PyPI, "1.0rc1", true},
		{PyPI, "1.0.dev3", true},
		{PyPI, "1.0.post1.dev1", true},
		{NPM, "1.0.0", false},
		{NPM, "1.0.0-rc.1", true},
		{Crates, "0.1.1-alpha", true},
		{Go, "v1.2.3+incompatible", false},
		{Go, "v0.0.0-20230101000000-abcdef123456", true},
		{Maven, "1.0", false},
		{Maven, "1.0-final", false},
		{Maven, "1.0-sp-1", false},
		{Maven, "1.0.Final-redhat-1", false},
		{Maven, "1.0-SNAPSHOT", true},
		{Maven, "2.0.0-M1", true},
		{Maven, "1.0-rc-1", true},
		{Maven, "5.0.0.Beta2", true},
		{Maven, "1.0a1", true},
		{RubyGems, "3.1.20", false},
		{RubyGems, "7.2.0.rc1", true},
		{RubyGems, "1.0.0-alpha.1", true},
		{NuGet, "13.0.3", false},
		{NuGet, "1.0.0.0+meta", false},
		{NuGet, "8.0.0-preview.7", true},
	} {
		got, err := Prerelease(tc.eco, tc.version)
		if err != nil || got != tc.want {
			t.Errorf("Prerelease(%s, %s) = %v, %v; want %v", tc.eco, tc.version, got, err, tc.want)
		}
	}
	if _, err := Prerelease(GitHub, "v1"); err == nil {
		t.Error("Prerelease(GitHub) succeeded; GitHub versions have no ordering")
	}
}
