// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import (
	"fmt"
	"strings"

	"github.com/Masterminds/semver/v3"
)

// compareSemver orders semantic versions with or without a v prefix, which
// covers Go module versions (pseudo-versions are semver prereleases) and npm
// and cargo versions. Build metadata, such as Go's +incompatible, does not
// take part in precedence.
func compareSemver(a, b string) (int, error) {
	va, err := parseSemver(a)
	if err != nil {
		return 0, err
	}
	vb, err := parseSemver(b)
	if err != nil {
		return 0, err
	}
	return va.Compare(vb), nil
}

func parseSemver(s string) (*semver.Version, error) {
	s = strings.TrimSpace(s)
	v, err := semver.NewVersion(s)
	if err != nil {
		return nil, fmt.Errorf("version %q is not semver: %w", s, err)
	}
	return v, nil
}
