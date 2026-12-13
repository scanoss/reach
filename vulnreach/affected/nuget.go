// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import (
	"fmt"
	"strings"
)

// compareNuGet orders NuGet versions (Major.Minor[.Patch[.Revision]][-Prerelease][+Build]):
// up to four numeric components (missing trailing parts equal 0), build
// metadata ignored, and dot-separated SemVer 2.0 prerelease labels compared
// case-insensitively per NuGetVersion rules.
func compareNuGet(a, b string) (int, error) {
	va, err := parseNuGet(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseNuGet(b)
	if err != nil {
		return 0, err
	}
	for i := 0; i < 4; i++ {
		if c := compareDecimal(va.parts[i], vb.parts[i]); c != 0 {
			return c, nil
		}
	}
	switch {
	case len(va.pre) == 0 && len(vb.pre) == 0:
		return 0, nil
	case len(va.pre) == 0:
		return 1, nil
	case len(vb.pre) == 0:
		return -1, nil
	}
	n := len(va.pre)
	if len(vb.pre) < n {
		n = len(vb.pre)
	}
	for i := 0; i < n; i++ {
		if c := compareNuGetLabel(va.pre[i], vb.pre[i]); c != 0 {
			return c, nil
		}
	}
	if len(va.pre) < len(vb.pre) {
		return -1, nil
	}
	if len(va.pre) > len(vb.pre) {
		return 1, nil
	}
	return 0, nil
}

type nugetVersion struct {
	parts [4]string
	pre   []string
}

func parseNuGet(raw string) (nugetVersion, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version: empty", raw)
	}
	// Strip optional +build metadata (must be non-empty when "+" is present).
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		build := s[idx+1:]
		if build == "" {
			return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version: empty build metadata", raw)
		}
		for i := 0; i < len(build); i++ {
			if !isNuGetIdentChar(build[i]) && build[i] != '.' {
				return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version", raw)
			}
		}
		s = s[:idx]
	}

	core := s
	var pre []string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		core = s[:idx]
		preStr := s[idx+1:]
		if preStr == "" {
			return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version: empty prerelease", raw)
		}
		labels := strings.Split(preStr, ".")
		for _, lbl := range labels {
			if lbl == "" {
				return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version: empty prerelease label", raw)
			}
			for i := 0; i < len(lbl); i++ {
				if !isNuGetIdentChar(lbl[i]) {
					return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version", raw)
				}
			}
		}
		pre = labels
	}

	rawParts := strings.Split(core, ".")
	if len(rawParts) < 1 || len(rawParts) > 4 {
		return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version", raw)
	}
	v := nugetVersion{parts: [4]string{"0", "0", "0", "0"}, pre: pre}
	for i, part := range rawParts {
		if !isAllDigits(part) {
			return nugetVersion{}, fmt.Errorf("version %q is not a NuGet version", raw)
		}
		v.parts[i] = trimLeadingZeros(part)
	}
	return v, nil
}

func compareNuGetLabel(a, b string) int {
	aNum, bNum := isAllDigits(a), isAllDigits(b)
	switch {
	case aNum && bNum:
		return compareDecimal(trimLeadingZeros(a), trimLeadingZeros(b))
	case aNum && !bNum:
		return -1
	case !aNum && bNum:
		return 1
	default:
		return strings.Compare(strings.ToLower(a), strings.ToLower(b))
	}
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func isNuGetIdentChar(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '-'
}
