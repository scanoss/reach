// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/golang"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// writes are bindings as `name@line kind fn=a-b block=e loop=a-b text`,
// each part left out when empty.
func writes(bindings []ValueBinding) []string {
	out := make([]string, 0, len(bindings))
	for _, b := range bindings {
		parts := []string{fmt.Sprintf("%s@%d", b.Name, b.Line)}
		if b.Kind != "" {
			parts = append(parts, b.Kind)
		}
		if b.FuncStart != 0 {
			parts = append(parts, fmt.Sprintf("fn=%d-%d", b.FuncStart, b.FuncEnd))
		}
		if b.BlockEnd != 0 {
			parts = append(parts, fmt.Sprintf("block=%d", b.BlockEnd))
		}
		if b.LoopStart != 0 {
			parts = append(parts, fmt.Sprintf("loop=%d-%d", b.LoopStart, b.LoopEnd))
		}
		if b.Text != "" {
			parts = append(parts, b.Text)
		}
		out = append(out, strings.Join(parts, " "))
	}
	return out
}

func TestValueWritesPython(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"writes into the value", "A = []\nA.append(1)\nA[0] = 2\nA.items[0] = 3\nA += [4]\ndel A[0]\nA.count(1)\n",
			[]string{"A@1 []", "A@2 mutated", "A@3 mutated", "A@4 mutated", "A@5 mutated", "A@6 mutated"}},
		{"a function scope",
			"A = []\ndef run(A, B=[]):\n    A = ['x']\n",
			[]string{"A@1 []", "@2 scope fn=2-3", "A@2 fn=2-3", "A@3 fn=2-3 ['x']"}},
		{"the name of a function belongs to the scope around it", "run = []\ndef run():\n    pass\n",
			[]string{"run@1 []", "run@2", "@2 scope fn=2-3"}},
		{"a branch and a loop",
			"def run(flag, items):\n    A = []\n    if flag:\n        A = ['x']\n    for item in items:\n        while item:\n            A = ['y']\n",
			[]string{"@1 scope fn=1-7", "A@2 fn=1-7 []", "A@4 fn=1-7 block=4 ['x']", "A@7 fn=1-7 block=7 loop=5-7 ['y']"}},
		{"a loop target, an alias, a walrus, an import",
			"A = []\nfor A in items:\n    pass\nwith open() as A:\n    pass\nif (A := load()):\n    pass\nimport A\nfrom lib import B as A\n",
			[]string{"A@1 []", "A@2 block=3 loop=2-3", "A@4", "A@6 block=7", "A@8", "A@9"}},
		{"a global declaration", "A = []\ndef run():\n    global A\n    A = ['x']\n",
			[]string{"A@1 []", "@2 scope fn=2-4", "A@3 outer fn=2-4", "A@4 fn=2-4 ['x']"}},
		{"a method that only another language's lists have writes nothing", "A = []\nA.push(1)\nA.splice(0)\n", []string{"A@1 []"}},
	} {
		got := writes(valueBindingsOf(t, python.GetLanguage(), pythonBindingSyntax, tc.src))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, got, tc.want)
		}
	}
}

func TestValueWritesNode(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"writes into the value",
			"const A = [];\nA.push(1);\nA[0] = 2;\nA.length++;\ndelete A.k;\nObject.assign(A, more);\nA.map(f);\n",
			[]string{"A@1 []", "A@2 mutated", "A@3 mutated", "A@4 mutated", "A@5 mutated", "A@6 mutated"}},
		{"an assignment of a name its function declares", "function run() {\n  let A;\n  A = ['x'];\n}\n",
			[]string{"@1 scope fn=1-4", "A@2 fn=1-4", "A@3 fn=1-4 ['x']"}},
		{"an assignment of an outer name", "let A = [];\nfunction run() {\n  A = ['x'];\n}\n",
			[]string{"A@1 []", "@2 scope fn=2-4", "A@3 mutated fn=2-4"}},
		{"a parameter, a catch parameter, a loop target, an import",
			"import A from 'lib';\nconst B = (A) => { A = ['x']; };\ntry {} catch (A) {}\nfor (const A of items) {}\n",
			[]string{"A@1", "@2 scope fn=2-2", "A@2 fn=2-2", "A@2 fn=2-2 ['x']", "A@3 block=3", "A@4 block=4 loop=4-4"}},
		{"a method that only another language's lists have writes nothing", "const A = [];\nA.append(1);\nA.update(more);\n", []string{"A@1 []"}},
	} {
		got := writes(valueBindingsOf(t, typescript.GetLanguage(), nodeBindingSyntax, tc.src))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, got, tc.want)
		}
	}
}

// A grammar is read with nothing but a syntax of its own.
func TestValueBindingsOfAnotherGrammar(t *testing.T) {
	first := func(n *sitter.Node, field string) *sitter.Node {
		if list := n.ChildByFieldName(field); list != nil {
			return list.NamedChild(0)
		}
		return nil
	}
	syntax := &bindingSyntax{
		name:   "identifier",
		values: map[string]bool{"composite_literal": true, "interpreted_string_literal": true},
		reads: map[string]func(*bindingCollector, *sitter.Node){
			"short_var_declaration": func(c *bindingCollector, n *sitter.Node) { c.assign(first(n, "left"), first(n, "right")) },
			"inc_statement":         func(c *bindingCollector, n *sitter.Node) { c.mutate(n.NamedChild(0)) },
		},
		scopes: map[string]bool{"function_declaration": true},
		loops:  map[string]bool{"for_statement": true},
	}
	src := "package p\nfunc run() {\n\ta := []string{\"x\"}\n\tfor {\n\t\ta++\n\t}\n}\n"
	want := []string{"@2 scope fn=2-7", `a@3 fn=2-7 []string{"x"}`, "a@5 mutated fn=2-7 block=6 loop=4-6"}
	if got := writes(valueBindingsOf(t, golang.GetLanguage(), syntax, src)); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}
