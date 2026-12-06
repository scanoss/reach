// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package skip

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDefaultMatcherKeepsDocsRoutesOfANodeApp(t *testing.T) {
	root := t.TempDir()
	write := func(rel string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("package.json")
	write("app/(docs)/docs/[[...slug]]/page.tsx")
	write("docs/guide.js")
	write("apps/web/package.json")
	write("apps/web/src/pages/doc/index.tsx")
	write("apps/web/docs/intro.js")
	write("service/app/docs/conf.py")
	write("app/docs/node_modules/lib/index.js")

	m := NewMatcher(DefaultPatternsForTarget(root), true)
	cases := []struct {
		rel   string
		isDir bool
		skip  bool
	}{
		{"app/(docs)/docs", true, false},
		{"app/(docs)/docs/[[...slug]]/page.tsx", false, false},
		{"apps/web/src/pages/doc", true, false},
		{"apps/web/src/pages/doc/index.tsx", false, false},
		// Documentation outside a route tree stays skipped.
		{"docs", true, true},
		{"docs/guide.js", false, true},
		{"apps/web/docs", true, true},
		// An app directory with no package.json beside it is not a route tree.
		{"service/app/docs", true, true},
		// Other default exclusions still apply inside a route tree.
		{"app/docs/node_modules", true, true},
	}
	for _, c := range cases {
		path := filepath.Join(root, filepath.FromSlash(c.rel))
		if got := ShouldSkipUnder(m, root, path, c.isDir); got != c.skip {
			t.Errorf("ShouldSkipUnder(%s) = %v, want %v", c.rel, got, c.skip)
		}
	}

	if !ShouldSkipUnder(NewMatcher(DefaultPatternsForTarget(root), false), root, filepath.Join(root, "app/(docs)/docs"), true) {
		t.Error("with the default policy off the patterns apply verbatim")
	}
}
