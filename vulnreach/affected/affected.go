// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package affected evaluates OSV "affected" ranges: does a package version
// fall inside the ranges an advisory names?
//
// The answer is three-valued. A version that cannot be ordered (a malformed
// version, a range of type GIT, an event this package cannot parse) is
// Unknown, never NotAffected: a caller that treats "not affected" as "safe to
// skip" must not be handed a guess.
package affected

import (
	"fmt"
	"sort"
	"strings"
)

// Ecosystem names the version ordering of a package, with OSV's spelling.
type Ecosystem string

// Ecosystems with a version ordering.
const (
	Go       Ecosystem = "Go"
	NPM      Ecosystem = "npm"
	PyPI     Ecosystem = "PyPI"
	Maven    Ecosystem = "Maven"
	Crates   Ecosystem = "crates.io"
	RubyGems Ecosystem = "RubyGems"
	NuGet    Ecosystem = "NuGet"
	// GitHub is a repository named by pkg:github/<owner>/<repo>, which C and
	// C++ components are. Its versions (SCANOSS spellings of tags, short
	// commit hashes) have no ordering: an advisory lists them one by one
	// and names the universe it classified (Affected.Universe).
	GitHub Ecosystem = "GitHub"
)

// ParseEcosystem reads an OSV ecosystem name or a purl type.
func ParseEcosystem(name string) (Ecosystem, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "go", "golang":
		return Go, true
	case "npm":
		return NPM, true
	case "pypi":
		return PyPI, true
	case "maven":
		return Maven, true
	case "crates.io", "cargo":
		return Crates, true
	case "rubygems", "gem", "ruby":
		return RubyGems, true
	case "nuget", "csharp":
		return NuGet, true
	case "github":
		return GitHub, true
	}
	return "", false
}

// Range types of OSV.
const (
	TypeSemver    = "SEMVER"
	TypeEcosystem = "ECOSYSTEM"
	TypeGit       = "GIT"
)

// Event is one OSV range event: exactly one field is set.
type Event struct {
	Introduced   string `json:"introduced,omitempty" yaml:"introduced,omitempty"`
	Fixed        string `json:"fixed,omitempty" yaml:"fixed,omitempty"`
	LastAffected string `json:"last_affected,omitempty" yaml:"last_affected,omitempty"`
	Limit        string `json:"limit,omitempty" yaml:"limit,omitempty"`
}

// Range is an OSV affected range: events ordered by version, not by position.
type Range struct {
	Type   string  `json:"type" yaml:"type"`
	Events []Event `json:"events" yaml:"events"`
}

// Affected is the affected block of one package of an advisory.
type Affected struct {
	Ranges []Range `json:"ranges,omitempty" yaml:"ranges,omitempty"`
	// Versions are versions the advisory lists one by one. OSV keeps them
	// beside ranges, as a union.
	Versions []string `json:"versions,omitempty" yaml:"versions,omitempty"`
	// Universe, for an ecosystem without a version ordering (GitHub), is
	// every version the advisory was classified against. A version in it
	// that no range or listed version names is not affected; a version
	// outside it was never classified and is Unknown.
	Universe []string `json:"universe,omitempty" yaml:"universe,omitempty"`
}

// Status is whether a version is affected.
type Status int

// The statuses. The zero value is Unknown, so a forgotten check fails closed.
const (
	Unknown Status = iota
	NotAffected
	InRange
)

func (s Status) String() string {
	switch s {
	case NotAffected:
		return "not_affected"
	case InRange:
		return "affected"
	}
	return "unknown"
}

// Validate reports a malformed range: an unknown type, no events, an event
// that sets none or several fields.
func (r Range) Validate() error {
	switch r.Type {
	case TypeSemver, TypeEcosystem, TypeGit:
	default:
		return fmt.Errorf("range type %q: want %s, %s or %s", r.Type, TypeSemver, TypeEcosystem, TypeGit)
	}
	if len(r.Events) == 0 {
		return fmt.Errorf("range has no events")
	}
	hasIntroduced := false
	for i, e := range r.Events {
		if n := e.fields(); n != 1 {
			return fmt.Errorf("events[%d]: exactly one of introduced, fixed, last_affected, limit, got %d", i, n)
		}
		hasIntroduced = hasIntroduced || e.Introduced != ""
	}
	if !hasIntroduced {
		return fmt.Errorf("range has no introduced event")
	}
	return nil
}

func (e Event) fields() int {
	n := 0
	for _, s := range []string{e.Introduced, e.Fixed, e.LastAffected, e.Limit} {
		if s != "" {
			n++
		}
	}
	return n
}

// Contains reports whether version of a package of ecosystem eco is affected:
// listed in Versions, or inside a range. Ranges that cannot decide make the
// answer Unknown unless another one proves it affected.
func (a Affected) Contains(eco Ecosystem, version string) Status {
	version = strings.TrimSpace(version)
	if eco == GitHub {
		return a.containsEnumerated(version)
	}
	cmp, ok := comparatorFor(eco)
	if !ok {
		return Unknown
	}
	for _, v := range a.Versions {
		if v == version {
			return InRange
		}
		if c, err := cmp(v, version); err == nil && c == 0 {
			return InRange
		}
	}
	undecided := false
	for _, r := range a.Ranges {
		switch r.contains(eco, version) {
		case InRange:
			return InRange
		case Unknown:
			undecided = true
		}
	}
	if undecided {
		return Unknown
	}
	if len(a.Ranges) == 0 && len(a.Versions) == 0 {
		// An advisory that says nothing about versions affects all of them.
		return Unknown
	}
	return NotAffected
}

// containsEnumerated decides a version of an ecosystem without an ordering
// by name alone: affected when a listed version or a point range
// ({introduced: v, last_affected: v}) names it, not affected when the
// universe holds it and no range could hold it, else Unknown.
func (a Affected) containsEnumerated(version string) Status {
	if version == "" {
		return Unknown
	}
	for _, v := range a.Versions {
		if strings.TrimSpace(v) == version {
			return InRange
		}
	}
	undecided := false
	for _, r := range a.Ranges {
		point, ok := r.point()
		switch {
		case !ok:
			// An interval with no ordering to read it by may hold the version.
			undecided = true
		case point == version:
			return InRange
		}
	}
	if undecided {
		return Unknown
	}
	for _, v := range a.Universe {
		if strings.TrimSpace(v) == version {
			return NotAffected
		}
	}
	return Unknown
}

// point is the one version of a range that opens and closes on it
// ({introduced: v, last_affected: v}), as enumerated advisories list each
// affected version.
func (r Range) point() (string, bool) {
	if r.Type == TypeGit || len(r.Events) != 2 {
		return "", false
	}
	var introduced, last string
	for _, e := range r.Events {
		switch {
		case e.Introduced != "":
			introduced = e.Introduced
		case e.LastAffected != "":
			last = e.LastAffected
		}
	}
	if introduced == "" || introduced == "0" || introduced != last {
		return "", false
	}
	return strings.TrimSpace(introduced), true
}

// contains reports whether version lies in the range.
func (r Range) contains(eco Ecosystem, version string) Status {
	if r.Type == TypeGit {
		return Unknown
	}
	cmp, ok := comparatorFor(eco)
	if r.Type == TypeSemver {
		cmp, ok = compareSemver, true
	}
	if !ok {
		return Unknown
	}
	events := append([]Event(nil), r.Events...)
	var sortErr error
	sort.SliceStable(events, func(i, j int) bool {
		a, b := events[i], events[j]
		c, err := compareEventVersions(cmp, a.version(), b.version())
		if err != nil {
			sortErr = err
			return false
		}
		if c != 0 {
			return c < 0
		}
		// At one version a closing event applies before an opening one, so
		// "fixed: 2, introduced: 2" is affected at 2.
		return a.Introduced == "" && b.Introduced != ""
	})
	if sortErr != nil {
		return Unknown
	}
	affected := false
	for _, e := range events {
		switch {
		case e.Introduced != "":
			c, err := compareEventVersions(cmp, version, e.Introduced)
			if err != nil {
				return Unknown
			}
			if c >= 0 {
				affected = true
			}
		case e.Fixed != "":
			c, err := cmp(version, e.Fixed)
			if err != nil {
				return Unknown
			}
			if c >= 0 {
				affected = false
			}
		case e.LastAffected != "":
			c, err := cmp(version, e.LastAffected)
			if err != nil {
				return Unknown
			}
			if c > 0 {
				affected = false
			}
		case e.Limit != "":
			c, err := cmp(version, e.Limit)
			if err != nil {
				return Unknown
			}
			if c >= 0 {
				return NotAffected
			}
		}
	}
	if affected {
		return InRange
	}
	return NotAffected
}

func (e Event) version() string {
	switch {
	case e.Introduced != "":
		return e.Introduced
	case e.Fixed != "":
		return e.Fixed
	case e.LastAffected != "":
		return e.LastAffected
	}
	return e.Limit
}

// compareEventVersions orders versions where "0" is the lowest of all, as
// OSV defines introduced "0".
func compareEventVersions(cmp comparator, a, b string) (int, error) {
	switch {
	case a == "0" && b == "0":
		return 0, nil
	case a == "0":
		return -1, nil
	case b == "0":
		return 1, nil
	}
	return cmp(a, b)
}

// A comparator orders two versions: negative, zero or positive; an error when
// either is not a version of its ordering.
type comparator func(a, b string) (int, error)

func comparatorFor(eco Ecosystem) (comparator, bool) {
	switch eco {
	case Go, NPM, Crates:
		return compareSemver, true
	case PyPI:
		return comparePEP440, true
	case Maven:
		return compareMaven, true
	case RubyGems:
		return compareRubyGems, true
	case NuGet:
		return compareNuGet, true
	}
	return nil, false
}
