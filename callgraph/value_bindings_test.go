// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"context"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// valueBindingsOf collects the value bindings of src, read with grammar.
func valueBindingsOf(t *testing.T, grammar *sitter.Language, syntax *bindingSyntax, src string) []ValueBinding {
	t.Helper()
	parser := sitter.NewParser()
	parser.SetLanguage(grammar)
	tree, err := parser.ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	defer tree.Close()
	return collectValueBindings(tree.RootNode(), []byte(src), syntax)
}

// assignments are bindings as `name@line:col text`.
func assignments(bindings []ValueBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, b := range bindings {
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s@%d:%d %s", b.Name, b.Line, b.Col, b.Text)))
	}
	return out
}

func TestValueBindingsPython(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"a literal of each kind", "A = ['a']\nB = {'k': 1}\nC = 'text'\nD = ('a', 'b')\nE = 'a' 'b'\n",
			[]string{"A@1:5 ['a']", "B@2:5 {'k': 1}", "C@3:5 'text'", "D@4:5 ('a', 'b')", "E@5:5 'a' 'b'"}},
		{"an annotated assignment", "A: list[str] = ['a']\n", []string{"A@1:16 ['a']"}},
		{"another value of a name that holds a literal", "A = ['a']\nA = load()\n", []string{"A@1:5 ['a']", "A@2:1"}},
		{"a name that never holds a literal", "A = load()\nB = 1\n", nil},
		{"a pattern of names", "A = ['a']\nA, B = pair()\n", []string{"A@1:5 ['a']", "A@2:1"}},
		{"literals passed to a call", "run(['a'], options={'k': 1}, name='text')\n", []string{"@1:5 ['a']", "@1:20 {'k': 1}"}},
		{"a literal on several lines", "A = {\n  'k': 1,\n}\n", []string{"A@1:5 {\n  'k': 1,\n}"}},
	} {
		got := assignments(valueBindingsOf(t, python.GetLanguage(), pythonBindingSyntax, tc.src))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, got, tc.want)
		}
	}
}

// A value larger than maxValueBindingText is not kept.
func TestValueBindingsSkipLargeText(t *testing.T) {
	src := "A = '" + strings.Repeat("x", maxValueBindingText) + "'\n"
	if got := valueBindingsOf(t, python.GetLanguage(), pythonBindingSyntax, src); len(got) != 0 {
		t.Errorf("bindings = %d, want none", len(got))
	}
}

// The parser records value bindings only when asked.
func TestWithValueBindingsPython(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.py")
	writeTestFile(t, path, "A = ['a']\nrun(A, ['b'])\n")
	for _, on := range []bool{false, true} {
		analysis, err := NewPythonParser(WithValueBindings(on)).parseFile(path, "app")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(literalArguments(analysis)); (got == 2) != on {
			t.Errorf("WithValueBindings(%v): %d literal arguments", on, got)
		}
	}
}

func TestValueBindingsNode(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"a literal of each kind", "const A = ['a'];\nlet B = { k: 1 };\nvar C = 'text';\nconst D = `text`;\n",
			[]string{"A@1:11 ['a']", "B@2:9 { k: 1 }", "C@3:9 'text'", "D@4:11 `text`"}},
		{"a literal behind a cast", "const A = ['a'] as const;\nconst B = ({ k: 1 } satisfies Options);\n",
			[]string{"A@1:11 ['a']", "B@2:12 { k: 1 }"}},
		{"a name that never holds a literal", "const A = load();\n", nil},
		{"a pattern of names", "let A = ['a'];\nconst { A: B, C } = load();\nconst [A] = load();\n", []string{"A@1:9 ['a']", "A@3:8"}},
		{"literals passed to a call", "run(['a'], { k: 1 } as Options, 'text');\n", []string{"@1:5 ['a']", "@1:12 { k: 1 }"}},
	} {
		got := assignments(valueBindingsOf(t, typescript.GetLanguage(), nodeBindingSyntax, tc.src))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, got, tc.want)
		}
	}
}

func TestWithValueBindingsNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.ts")
	writeTestFile(t, path, "const A = ['a'];\nrun(A, ['b']);\n")
	for _, on := range []bool{false, true} {
		analysis, err := NewNodeParser(WithValueBindings(on)).ParseFile(path, "app")
		if err != nil {
			t.Fatal(err)
		}
		if got := len(literalArguments(analysis)); (got == 2) != on {
			t.Errorf("WithValueBindings(%v): %d literal arguments", on, got)
		}
	}
}

// literalArguments are the LITERAL nodes of every call of the file, as
// `call@line arg<i> name=text@line:col ...`, the argument's own literal first.
func literalArguments(analysis *FileAnalysis) []string {
	var out []string
	for i := range analysis.Functions {
		for _, call := range analysis.Functions[i].Calls {
			for k, slot := range call.ArgumentSources {
				for _, n := range slot {
					if n.Type != sourceNodeLiteral {
						continue
					}
					parts := []string{fmt.Sprintf("%s@%d arg%d %s@%d:%d", call.Callee.Name, call.Line, k, n.Value, n.Location.Line, n.Location.Column)}
					for _, held := range n.SourceNodes {
						parts = append(parts, fmt.Sprintf("%s=%s@%d:%d", held.Name, held.Value, held.Location.Line, held.Location.Column))
					}
					out = append(out, strings.Join(parts, " "))
				}
			}
		}
	}
	return out
}

func TestLiteralArgumentsPython(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.py")
	writeTestFile(t, path, `import lib
ARGS = ["-y", PKG]
PKG = "p"
OPTS = {"args": ARGS}
def run(flag):
    local = ["x"]
    lib.go(OPTS, local, [1, PKG], name="n", **OPTS)
    def inner():
        lib.go(local)
    if flag:
        OPTS["k"] = 1
`)
	analysis, err := NewPythonParser(WithValueBindings(true)).parseFile(path, "app")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range literalArguments(analysis) {
		t.Log(line)
	}
}

func TestLiteralArgumentsNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.ts")
	writeTestFile(t, path, `import { go, Pool } from "lib";
const ARGS = ["-y", "p"];
const BASE = { math: { command: "npx", args: ARGS } };
export function run(url: string) {
  go({ ...BASE, far: { url } }, ARGS);
  return new Pool({ servers: BASE } as const);
}
`)
	analysis, err := NewNodeParser(WithValueBindings(true)).ParseFile(path, "app")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range literalArguments(analysis) {
		t.Log(line)
	}
}
