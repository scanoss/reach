// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func numberedLines(first, last int) []string {
	lines := make([]string, 0, last-first+1)
	for i := first; i <= last; i++ {
		lines = append(lines, fmt.Sprintf("line %d", i))
	}
	return lines
}

func writeExcerptSource(t *testing.T, path, content string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The window is the focus line and ExcerptContextLines either side, clipped
// to the file; a line is cut at ExcerptLineMaxRunes runes.
func TestSourceExcerptsWindow(t *testing.T) {
	root := t.TempDir()
	path := filepath.Join(root, "a.py")
	writeExcerptSource(t, path, strings.Join(numberedLines(1, 10), "\n")+"\n")
	x := NewSourceExcerpts([]string{root}, nil)
	for _, tc := range []struct {
		focus int
		want  ExportExcerpt
	}{
		{5, ExportExcerpt{StartLine: 2, FocusLine: 5, Lines: numberedLines(2, 8)}},
		{1, ExportExcerpt{StartLine: 1, FocusLine: 1, Lines: numberedLines(1, 4)}},
		{10, ExportExcerpt{StartLine: 7, FocusLine: 10, Lines: numberedLines(7, 10)}},
	} {
		got, why := x.Excerpt(path, tc.focus)
		if why != "" || !reflect.DeepEqual(*got, tc.want) {
			t.Errorf("focus %d: %+v (%s), want %+v", tc.focus, got, why, tc.want)
		}
	}
	t.Chdir(root)
	if got, why := NewSourceExcerpts([]string{"."}, nil).Excerpt("a.py", 1); got == nil {
		t.Errorf("a relative root and path: %s", why)
	}
	if _, why := x.Excerpt(path, 11); why != ExcerptOutOfRange {
		t.Errorf("line 11: %q, want out_of_range", why)
	}

	long := filepath.Join(root, "long.py")
	writeExcerptSource(t, long, strings.Repeat("é", ExcerptLineMaxRunes+5)+"\r\n")
	got, _ := x.Excerpt(long, 1)
	if !got.Truncated || len([]rune(got.Lines[0])) != ExcerptLineMaxRunes {
		t.Errorf("long line: %+v", got)
	}
}

// Only files under a root are read, symlinks resolved.
func TestSourceExcerptsRoots(t *testing.T) {
	root, outside := t.TempDir(), t.TempDir()
	secret := filepath.Join(outside, "secret.txt")
	writeExcerptSource(t, secret, "secret\n")
	link := filepath.Join(root, "link.txt")
	if err := os.Symlink(secret, link); err != nil {
		t.Skip(err)
	}
	x := NewSourceExcerpts([]string{root, ""}, nil)
	for _, path := range []string{secret, link, filepath.Join(root, "missing.go"), ""} {
		if got, why := x.Excerpt(path, 1); got != nil || why != ExcerptNoSource {
			t.Errorf("%q: %+v %q, want no_source", path, got, why)
		}
	}
	unreadable := NewSourceExcerpts([]string{outside}, func(string) ([]byte, error) { return nil, os.ErrPermission })
	if _, why := unreadable.Excerpt(secret, 1); why != ExcerptUnreadable {
		t.Errorf("unreadable: %q", why)
	}
}
