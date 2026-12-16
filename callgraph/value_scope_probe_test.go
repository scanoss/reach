// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"path/filepath"
	"slices"
	"testing"
)

// An attribute or a keyword is no read of the file variable of that name:
// its literal is not attached to the argument.
func TestLiteralArgumentsNamesNotVariablesPython(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.py")
	writeTestFile(t, path, `import lib
y = "file"
def run(obj):
    lib.go([obj.y], [z(y=1)])
`)
	analysis, err := NewPythonParser(WithArgumentLiterals(true)).parseFile(path, "app")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{`go@4 arg0 [obj.y]@4:12`, `go@4 arg1 [z(y=1)]@4:21`}
	if got := literalArguments(analysis); !slices.Equal(got, want) {
		t.Errorf("literal arguments = %q, want %q", got, want)
	}
}
