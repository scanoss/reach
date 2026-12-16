// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"fmt"
	"slices"
	"strings"
	"testing"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// usesOf are the uses of names in src that hand their value on, as
// `name@line:col`, with `!` for one that may rebind the name and `*` for one
// that may rebind every variable of the name, and the names a value read as
// `name>target`.
func usesOf(t *testing.T, grammar *sitter.Language, syntax *bindingSyntax, src string) []string {
	t.Helper()
	c := collectValueWrites(parseValueSource(t, grammar, src), []byte(src), syntax)
	var out []string
	for _, w := range c.writes {
		if mark, isUse := map[writeKind]string{writePass: "", writeUse: "", writeRebind: "!", writeRebindAll: "*"}[w.kind]; isUse {
			out = append(out, fmt.Sprintf("%s@%d:%d%s", w.name, w.node.StartPoint().Row+1, w.node.StartPoint().Column+1, mark))
		}
	}
	for _, f := range c.feeds {
		out = append(out, f.name+">"+f.target.Content([]byte(src)))
	}
	return out
}

type usesCase struct {
	name, src string
	want      []string
}

func checkUses(t *testing.T, grammar *sitter.Language, syntax *bindingSyntax, cases []usesCase) {
	t.Helper()
	for _, tc := range cases {
		if got := usesOf(t, grammar, syntax, tc.src); !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %s\n want %s", tc.name, strings.Join(got, " | "), strings.Join(tc.want, " | "))
		}
	}
}

// Only a read listed as leaving the value alone is no use. Each source
// starts with `A = []`: the uses of a name that holds no literal are not kept.
func TestValueUsesPython(t *testing.T) {
	cases := []usesCase{
		{"reads that leave the value alone", "if A == B and not A:\n    pass\nx: A = f'{A}'\n", nil},
		{"an argument", "run(A, k=A, *A, **A)\nrun([A, {'k': A}])\n", []string{"A@2:5", "A@2:10", "A@2:14", "A@2:19", "A@3:6", "A@3:15"}},
		{"a value another name is given", "B = A\nC = [A, {'k': (A)}]\n", []string{"A>B", "A>C", "A>C"}},
		{"a receiver, a subscript, a value kept elsewhere", "A.append(1)\nA['k'] = 1\ndel A[0]\nA.k.b()\nx['k'] = [A]\n",
			[]string{"A@2:1", "A@3:1", "A@4:5", "A@5:1", "A@6:11"}},
		{"a value that goes elsewhere", "B = A if c else []\nB, C = A, 1\nfor i in A:\n    pass\ndef g(x=A):\n    return A\nD = [A] + []\n",
			[]string{"A@2:5", "A@3:8", "A@4:10", "A@6:9", "A@7:12", "A@8:6"}},
		{"a name given another value", "A += [1]\ndel A\n", []string{"A@2:1!", "A@3:5!"}},
		{"a name of an outer scope", "def f():\n    global A\n    A = 'a'\n", []string{"A@3:12*"}},
		{"a comprehension", "[run(A) for A in B]\n", []string{"A@2:6", "A@2:13*"}},
		{"a name another name was given", "B = A\nB.append(1)\n", []string{"B@3:1", "A>B"}},
		{"names that are no variable", "run(A=1).A\nimport lib.A\n", nil},
	}
	for i := range cases {
		cases[i].src = "A = []\n" + cases[i].src
	}
	checkUses(t, python.GetLanguage(), pythonBindingSyntax, cases)
}

// A star import is no write of one name: it may rebind any.
func TestValueUsesStarImport(t *testing.T) {
	src := "A = 'a'\nfrom lib import *\n"
	c := collectValueWrites(parseValueSource(t, python.GetLanguage(), src), []byte(src), pythonBindingSyntax)
	if len(c.writes) != 1 || !slices.Equal(c.rebinds, []uint32{24}) {
		t.Errorf("writes = %d, rebinds = %v", len(c.writes), c.rebinds)
	}
}

func TestValueUsesCasePattern(t *testing.T) {
	got := valueWritesOf(t, python.GetLanguage(), pythonBindingSyntax, "match x:\n    case [A, lib.B]:\n        pass\n")
	if !slices.Contains(got, "declare A@2:10") {
		t.Errorf("writes = %v", got)
	}
}

func TestValueUsesNode(t *testing.T) {
	cases := []usesCase{
		{"reads that leave the value alone", "if (A === B) {}\nconst s = `${A}`;\n", nil},
		{"an argument", "run(A, ...A);\nnew Run({ k: A, A });\n", []string{"A@2:5", "A@2:11", "A@3:14", "A@3:17"}},
		{"a value another name is given", "const B = A;\nC = [A, { k: (A as T) }];\n", []string{"A>B", "A>C", "A>C"}},
		{"a receiver, a subscript, a value kept elsewhere", "A.push(1);\nA[0] = 1;\ndelete A.k;\nA?.k();\n(A as T).k();\nx.k = [A];\nconst [B] = [A];\nconst C = A || [];\n",
			[]string{"A@2:1", "A@3:1", "A@4:8", "A@5:1", "A@6:2", "A@7:8", "A@8:14", "A@9:11"}},
		{"a name given another value", "A += 'a';\nA++;\n[A] = pair();\n({ A } = pair());\nfor (A of items) {}\n",
			[]string{"A@2:1!", "A@3:1!", "A@4:2!", "A@5:4!", "A@6:6!"}},
	}
	for i := range cases {
		cases[i].src = "let A = [];\n" + cases[i].src
	}
	checkUses(t, typescript.GetLanguage(), nodeBindingSyntax, cases)
}
