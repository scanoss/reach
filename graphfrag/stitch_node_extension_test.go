// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

func TestTrimNodeSpecifierExtension(t *testing.T) {
	cases := []struct {
		key, want string
		ok        bool
	}{
		{"qs/lib/parse.js.default", "qs/lib/parse.default", true},
		{"pkg/index.mjs.(default).write", "pkg/index.(default).write", true},
		{"@scope/pkg/lib/a.cjs.f", "@scope/pkg/lib/a.f", true},
		{"pkg/lib/a.b.js.f", "pkg/lib/a.b.f", true},
		// A package named with a dot, not a deep path.
		{"highlight.js.default", "", false},
		// A subpath of such a package keeps the package's name.
		{"highlight.js/lib/core.default", "", false},
		{"qs/lib/parse.default", "", false},
		{"pkg/lib/a.(T>js.x()).f", "", false},
	}
	for _, tc := range cases {
		got, ok := trimNodeSpecifierExtension(tc.key)
		if got != tc.want || ok != tc.ok {
			t.Errorf("trimNodeSpecifierExtension(%q) = %q, %v; want %q, %v", tc.key, got, ok, tc.want, tc.ok)
		}
	}
}
