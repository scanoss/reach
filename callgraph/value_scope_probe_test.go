// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"fmt"
	"path/filepath"
	"slices"
	"strings"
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

// With flow trees on, the LITERAL node of a tuple argument leaves the
// argument's flow nodes as they are without the option.
func TestLiteralArgumentsKeepFlowShapePython(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.py")
	writeTestFile(t, path, `import threading
KEY = "k"
def work(key, mode):
    pass
def run(x):
    threading.Thread(target=work, args=(KEY, x)).start()
    threading.Thread(target=work, args=[x, "m"]).start()
`)
	shape := func(on bool) []string {
		analysis, err := NewPythonParser(WithFlowReturns(true), WithArgumentLiterals(on)).parseFile(path, "app")
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, fn := range analysis.Functions {
			for _, call := range fn.Calls {
				for k, slot := range call.ArgumentSources {
					var types []string
					for i := range slot {
						if slot[i].Type != sourceNodeLiteral {
							types = append(types, strings.Join(flowShape(&slot[i]), ","))
						}
					}
					out = append(out, fmt.Sprintf("%s@%d arg%d %d/%d %v", call.Callee.Name, call.Line, k, len(types), len(slot), types))
				}
			}
		}
		return out
	}
	off, on := shape(false), shape(true)
	for i := range on {
		t.Log(on[i])
	}
	if !slices.Equal(off, on) {
		t.Errorf("flow nodes changed:\n off %q\n on  %q", off, on)
	}
}
