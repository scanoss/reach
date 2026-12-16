// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"
)

// A file attaches literal text up to the cap: the calls past it get no
// literal, and no literal is cut short.
func TestLiteralArgumentsFileCap(t *testing.T) {
	element := `"` + strings.Repeat("x", 62) + `"`
	list := "[" + strings.Repeat(element+", ", 127) + element + "]" // about 8 KiB
	calls := 2*maxFileLiteralText/len(list) + 1
	var src strings.Builder
	src.WriteString("import lib\n")
	for i := 0; i < calls; i++ {
		fmt.Fprintf(&src, "lib.go(%s)\n", list)
	}
	path := filepath.Join(t.TempDir(), "app.py")
	writeTestFile(t, path, src.String())
	analysis, err := NewPythonParser(WithArgumentLiterals(true)).parseFile(path, "app")
	if err != nil {
		t.Fatal(err)
	}
	with, attached := 0, 0
	for i := range analysis.Functions {
		for _, call := range analysis.Functions[i].Calls {
			for _, slot := range call.ArgumentSources {
				for _, n := range slot {
					if n.Type != sourceNodeLiteral {
						continue
					}
					with++
					attached += len(n.Value)
					if n.Value != list {
						t.Fatalf("a literal of %d bytes, want the whole %d", len(n.Value), len(list))
					}
				}
			}
		}
	}
	if with == 0 || with >= calls {
		t.Fatalf("%d of %d calls carry a literal, want some but not all", with, calls)
	}
	if attached <= maxFileLiteralText || attached > maxFileLiteralText+len(list) {
		t.Errorf("%d bytes attached, want just past the cap of %d", attached, maxFileLiteralText)
	}
}
