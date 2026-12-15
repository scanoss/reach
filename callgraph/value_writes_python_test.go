// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/python"
)

// parseValueSource parses src with grammar for a test of the value writes.
func parseValueSource(t *testing.T, grammar *sitter.Language, src string) *sitter.Node {
	t.Helper()
	parser := sitter.NewParser()
	parser.SetLanguage(grammar)
	tree, err := parser.ParseCtx(context.Background(), nil, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(tree.Close)
	return tree.RootNode()
}

// valueWritesOf are the writes of src as `kind name@line:col [in scope] [= literal]`.
func valueWritesOf(t *testing.T, grammar *sitter.Language, syntax *bindingSyntax, src string) []string {
	t.Helper()
	c := collectValueWrites(parseValueSource(t, grammar, src), []byte(src), syntax)
	kinds := map[writeKind]string{writeDeclare: "declare", writeAssign: "assign", writeMutate: "mutate", writeOuter: "outer"}
	out := make([]string, 0, len(c.writes))
	for _, w := range c.writes {
		line := fmt.Sprintf("%s %s@%d:%d", kinds[w.kind], w.name, w.node.StartPoint().Row+1, w.node.StartPoint().Column+1)
		if w.scope != nil && w.scope.Parent() != nil {
			line += " in " + w.scope.Type()
		}
		if w.value != nil {
			line += " = " + w.value.Content([]byte(src))
		}
		out = append(out, line)
	}
	return out
}

func TestValueWritesPython(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"a literal of each kind", "A = ['a']\nB = {'k': 1}\nC = 'text'\nD = ('a', 'b')\nE = 'a' 'b'\nF = (['f'])\n",
			[]string{"declare A@1:1 = ['a']", "declare B@2:1 = {'k': 1}", "declare C@3:1 = 'text'", "declare D@4:1 = ('a', 'b')", "declare E@5:1 = 'a' 'b'", "declare F@6:1 = ['f']"}},
		{"an annotation", "A: list[str] = ['a']\nB: int\n", []string{"declare A@1:1 = ['a']"}},
		{"any other value", "A = load()\nB = 1\n", []string{"declare A@1:1", "declare B@2:1"}},
		{"names bound without a value", "A, B = pair()\nfor C in items:\n    pass\nwith f() as D:\n    pass\nimport lib.sub\nfrom lib import E as F\n(G := 1)\n",
			[]string{"declare A@1:1", "declare B@1:4", "declare C@2:5", "declare D@4:13", "declare lib@6:8", "declare F@7:22", "declare G@8:2"}},
		{"a function and a class", "def f(a, b=1, *c, **d):\n    X = 'x'\nclass K:\n    Y = 'y'\n",
			[]string{"declare f@1:5", "declare a@1:7 in function_definition", "declare b@1:10 in function_definition", "declare c@1:16 in function_definition",
				"declare d@1:21 in function_definition", "declare X@2:5 in function_definition = 'x'", "declare K@3:7", "declare Y@4:5 in class_definition = 'y'"}},
	} {
		got := valueWritesOf(t, python.GetLanguage(), pythonBindingSyntax, tc.src)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %s\n want %s", tc.name, strings.Join(got, " | "), strings.Join(tc.want, " | "))
		}
	}
}

// A literal larger than maxValueText is not kept.
func TestValueWritesSkipLargeText(t *testing.T) {
	src := "A = '" + strings.Repeat("x", maxValueText) + "'\n"
	if got := valueWritesOf(t, python.GetLanguage(), pythonBindingSyntax, src); !slices.Equal(got, []string{"declare A@1:1"}) {
		t.Errorf("writes = %q", got)
	}
}
