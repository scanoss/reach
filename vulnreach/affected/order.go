// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import "fmt"

// Compare orders two versions of a package of eco with the ordering Contains
// uses for ranges: semver for Go, npm and crates.io, PEP 440 for PyPI and
// Maven's ComparableVersion for Maven. It fails for an ecosystem without an
// ordering (GitHub) and for a version its ordering cannot read.
func Compare(eco Ecosystem, a, b string) (int, error) {
	cmp, ok := comparatorFor(eco)
	if !ok {
		return 0, fmt.Errorf("ecosystem %q has no version ordering", eco)
	}
	return cmp(a, b)
}

// Prerelease reports whether version is a pre-release in eco's ordering: a
// semver pre-release (Go pseudo-versions included), a PEP 440 pre or dev
// release, or a Maven version with a qualifier ranked below the release
// (alpha, beta, milestone, rc, snapshot). It fails as Compare does.
func Prerelease(eco Ecosystem, version string) (bool, error) {
	switch eco {
	case Go, NPM, Crates:
		v, err := parseSemver(version)
		if err != nil {
			return false, err
		}
		return v.Prerelease() != "", nil
	case PyPI:
		v, err := parsePEP440(version)
		if err != nil {
			return false, err
		}
		return v.pre.set || v.dev.set, nil
	case Maven:
		l, err := parseMaven(version)
		if err != nil {
			return false, err
		}
		return l.prerelease(), nil
	case RubyGems:
		v, err := parseRubyGems(version)
		if err != nil {
			return false, err
		}
		return v.prerelease, nil
	case NuGet:
		v, err := parseNuGet(version)
		if err != nil {
			return false, err
		}
		return len(v.pre) > 0, nil
	}
	return false, fmt.Errorf("ecosystem %q has no version ordering", eco)
}

// prerelease reports whether the list holds a qualifier ranked below the
// release ("" in mavenQualifiers).
func (l *mavenList) prerelease() bool {
	for _, it := range l.items {
		switch it := it.(type) {
		case mavenString:
			if it.key() < mavenReleaseIndex {
				return true
			}
		case *mavenList:
			if it.prerelease() {
				return true
			}
		}
	}
	return false
}
