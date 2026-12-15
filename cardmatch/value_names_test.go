// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/literal"
)

// namesAt are the names a call at the given line of src can resolve.
func namesAt(t *testing.T, file, src string, line int) callNames {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	ecosystem, lang := "python", literal.Python
	if filepath.Ext(file) != ".py" {
		ecosystem, lang = "node", literal.JavaScript
	}
	parser := callgraph.NewParserForEcosystem(ecosystem, callgraph.WithValueBindings(true))
	graph, err := callgraph.NewBuilderForEcosystem(ecosystem, parser).BuildFromDirectories([]callgraph.PackageDir{{Dir: dir}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var recorded []callgraph.ValueBinding
	for _, list := range graph.ValueBindings {
		recorded = list
	}
	bindings := make([]valueBinding, len(recorded))
	for i, b := range recorded {
		bindings[i] = valueBinding{
			Name: b.Name, Line: b.Line, Col: b.Col, Text: b.Text, Kind: b.Kind,
			FuncStart: b.FuncStart, FuncEnd: b.FuncEnd, BlockEnd: b.BlockEnd, LoopStart: b.LoopStart, LoopEnd: b.LoopEnd,
		}
	}
	return newCallNames(lang, bindings, line)
}

// A name resolves to the literal it holds only when nothing else can have
// written it by the time the call runs.
func TestCallNamesResolve(t *testing.T) {
	for _, tc := range []struct {
		name, file, src string
		line            int // of the call that reads A
		want            any // nil: not known
	}{
		{"a module constant", "a.py", "A = 'x'\nrun(A)\n", 2, "x"},
		{"the last assignment before the call", "a.py", "A = 'x'\nA = 'y'\nrun(A)\nA = 'z'\n", 3, "y"},
		{"assigned something else since", "a.py", "A = 'x'\nA = load()\nrun(A)\n", 3, nil},
		{"written into since", "a.py", "A = ['x']\nA.append('y')\nrun(A)\n", 3, nil},
		{"written into later", "a.py", "A = 'x'\nrun(A)\nA += 'y'\n", 2, "x"},
		{"assigned in a branch the call is outside of", "a.py", "A = 'x'\nif flag:\n    A = 'y'\nrun(A)\n", 4, nil},
		{"assigned in the branch the call is in", "a.py", "if flag:\n    A = 'y'\n    run(A)\n", 3, "y"},
		{"assigned later in a loop around the call", "a.py", "A = 'x'\nfor i in items:\n    run(A)\n    A = 'y'\n", 3, nil},
		{"written into in a loop around the call", "a.py", "A = ['x']\nfor i in items:\n    run(A)\n    A.append(i)\n", 3, nil},
		{"a local", "a.py", "def f():\n    A = 'x'\n    run(A)\n", 3, "x"},
		{"a local shadows the module's name", "a.py", "A = 'x'\ndef f():\n    A = load()\n    run(A)\n", 4, nil},
		{"a parameter", "a.py", "A = 'x'\ndef f(A):\n    run(A)\n", 3, nil},
		{"a module constant read from a function", "a.py", "A = 'x'\ndef f():\n    run(A)\n", 3, "x"},
		{"a module name assigned twice, read from a function", "a.py", "A = 'x'\nA = 'y'\ndef f():\n    run(A)\n", 4, nil},
		{"a module name a function declares global", "a.py", "A = 'x'\ndef g():\n    global A\n    A = 'y'\ndef f():\n    run(A)\n", 6, nil},
		{"a closure variable", "a.py", "def f():\n    A = 'x'\n    def g():\n        run(A)\n", 4, "x"},
		{"a closure variable a nested function writes into", "a.py", "def f():\n    A = ['x']\n    def g():\n        A.append(1)\n    run(A)\n", 5, nil},
		{"another function's local", "a.py", "def f():\n    A = 'x'\ndef g():\n    run(A)\n", 4, nil},
		{"an import", "a.py", "A = 'x'\nfrom lib import A\nrun(A)\n", 3, nil},
		{"a const", "a.ts", "const A = ['x'];\nrun(A);\n", 2, literal.List{{Value: "x", Line: 1, Col: 12}}},
		{"a let assigned in its function", "a.ts", "function f() {\n  let A;\n  A = 'y';\n  run(A);\n}\n", 4, "y"},
		{"an outer variable a function assigns", "a.ts", "let A = 'x';\nfunction g() { A = 'y'; }\nfunction f() {\n  run(A);\n}\n", 4, nil},
		{"a name never assigned a literal", "a.py", "run(A)\n", 1, nil},
	} {
		got, ok := namesAt(t, tc.file, tc.src, tc.line).resolve("A")
		if ok != (tc.want != nil) || !equalValues(got, tc.want) {
			t.Errorf("%s: resolve = %#v, %v; want %#v", tc.name, got, ok, tc.want)
		}
	}
}

func equalValues(a, b any) bool {
	al, aIsList := a.(literal.List)
	bl, bIsList := b.(literal.List)
	if !aIsList || !bIsList {
		return a == b
	}
	if len(al) != len(bl) {
		return false
	}
	for i := range al {
		if al[i] != bl[i] {
			return false
		}
	}
	return true
}

// Text written at a call is placed inside the literal argument that holds it.
func TestCallNamesLocate(t *testing.T) {
	src := "run(\n    {'a': 1,\n     'b': ['x']},\n)\nrun(['x'])\n"
	for _, tc := range []struct {
		text      string
		at        int
		line, col int
	}{
		{"{'a': 1,\n     'b': ['x']}", 1, 2, 5},
		{"['x']", 1, 3, 11},
		{"['x']", 5, 5, 5},
		{"other", 1, 1, 0},
	} {
		if line, col := namesAt(t, "a.py", src, tc.at).locate(tc.text); line != tc.line || col != tc.col {
			t.Errorf("locate(%q) from line %d = %d:%d, want %d:%d", tc.text, tc.at, line, col, tc.line, tc.col)
		}
	}
}
