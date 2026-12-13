// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import (
	"fmt"
	"strings"
)

// compareRubyGems orders RubyGems versions according to Gem::Version#<=>:
// dashes expand to ".pre.", runs of digits and letters split into typed
// segments, trailing zeros before the first letter segment and at the end are
// stripped, and missing segments default to 0 (with integers ranking above
// string prerelease segments).
func compareRubyGems(a, b string) (int, error) {
	va, err := parseRubyGems(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseRubyGems(b)
	if err != nil {
		return 0, err
	}
	return compareRubyGemsSegments(va.segments, vb.segments), nil
}

type rubyGemSeg struct {
	isStr bool
	val   string // canonical decimal digits (no leading zeros, "0" for zero) or raw ASCII letters
}

type rubyGemVersion struct {
	segments   []rubyGemSeg
	prerelease bool
}

func parseRubyGems(raw string) (rubyGemVersion, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return rubyGemVersion{}, fmt.Errorf("version %q is not a RubyGems version: empty", raw)
	}
	// Gem::Version::VERSION_PATTERN requires a leading digit and allows only
	// ASCII alphanumerics, dots and dashes (no leading/trailing separators or
	// consecutive separators).
	if s[0] < '0' || s[0] > '9' {
		return rubyGemVersion{}, fmt.Errorf("version %q is not a RubyGems version", raw)
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlnum := (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		if !isAlnum && c != '.' && c != '-' {
			return rubyGemVersion{}, fmt.Errorf("version %q is not a RubyGems version", raw)
		}
		if (c == '.' || c == '-') && (i == len(s)-1 || s[i+1] == '.' || s[i+1] == '-') {
			return rubyGemVersion{}, fmt.Errorf("version %q is not a RubyGems version", raw)
		}
	}

	// Gem::Version normalizes "-" to ".pre." before splitting into segments.
	normalized := strings.ReplaceAll(s, "-", ".pre.")
	var segs []rubyGemSeg
	prerelease := false
	for i := 0; i < len(normalized); {
		if normalized[i] == '.' {
			i++
			continue
		}
		if normalized[i] >= '0' && normalized[i] <= '9' {
			j := i
			for j < len(normalized) && normalized[j] >= '0' && normalized[j] <= '9' {
				j++
			}
			segs = append(segs, rubyGemSeg{val: trimLeadingZeros(normalized[i:j])})
			i = j
			continue
		}
		j := i
		for j < len(normalized) && ((normalized[j] >= 'a' && normalized[j] <= 'z') || (normalized[j] >= 'A' && normalized[j] <= 'Z')) {
			j++
		}
		segs = append(segs, rubyGemSeg{isStr: true, val: normalized[i:j]})
		prerelease = true
		i = j
	}
	if len(segs) == 0 {
		return rubyGemVersion{}, fmt.Errorf("version %q is not a RubyGems version", raw)
	}
	return rubyGemVersion{
		segments:   canonicalRubyGemsSegments(segs),
		prerelease: prerelease,
	}, nil
}

// canonicalRubyGemsSegments matches Gem::Version#canonical_segments: drop
// trailing zero segments from the numeric prefix (before the first string
// segment) and from the end of the version.
func canonicalRubyGemsSegments(segs []rubyGemSeg) []rubyGemSeg {
	firstStr := len(segs)
	for i, seg := range segs {
		if seg.isStr {
			firstStr = i
			break
		}
	}
	numEnd := firstStr
	for numEnd > 0 && !segs[numEnd-1].isStr && segs[numEnd-1].val == "0" {
		numEnd--
	}
	preEnd := len(segs)
	for preEnd > firstStr && !segs[preEnd-1].isStr && segs[preEnd-1].val == "0" {
		preEnd--
	}
	out := make([]rubyGemSeg, 0, numEnd+(preEnd-firstStr))
	out = append(out, segs[:numEnd]...)
	out = append(out, segs[firstStr:preEnd]...)
	return out
}

func compareRubyGemsSegments(a, b []rubyGemSeg) int {
	n := len(a)
	if len(b) > n {
		n = len(b)
	}
	zero := rubyGemSeg{val: "0"}
	for i := 0; i < n; i++ {
		sa, sb := zero, zero
		if i < len(a) {
			sa = a[i]
		}
		if i < len(b) {
			sb = b[i]
		}
		switch {
		case !sa.isStr && !sb.isStr:
			if c := compareDecimal(sa.val, sb.val); c != 0 {
				return c
			}
		case sa.isStr && sb.isStr:
			if c := strings.Compare(sa.val, sb.val); c != 0 {
				return c
			}
		case !sa.isStr && sb.isStr:
			// Integers always rank above prerelease letter segments.
			return 1
		default:
			return -1
		}
	}
	return 0
}

func trimLeadingZeros(digits string) string {
	s := strings.TrimLeft(digits, "0")
	if s == "" {
		return "0"
	}
	return s
}

func compareDecimal(a, b string) int {
	if len(a) != len(b) {
		if len(a) < len(b) {
			return -1
		}
		return 1
	}
	return strings.Compare(a, b)
}
