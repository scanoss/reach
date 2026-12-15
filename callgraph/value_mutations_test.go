// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"strings"
	"testing"

	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

func TestValueMutationsPython(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"a name given another name", "A = ['a']\nB = A\n", []string{"declare A@1:1 = ['a']", "declare B@2:1", "mutate A@2:5"}},
		{"writes into a value", "A.append(1)\nA['k'] = 1\nA.b.c = 1\nA += [1]\ndel A[0]\n",
			[]string{"mutate A@1:1", "mutate A@2:1", "mutate A@3:1", "mutate A@4:1", "mutate A@5:5"}},
		{"a name of an outer scope", "def f():\n    global A\n    A = 'a'\n",
			[]string{"declare f@1:5", "outer A@2:5", "declare A@3:5 in function_definition = 'a'"}},
		{"a case pattern", "match x:\n    case [A, lib.B]:\n        pass\n", []string{"declare A@2:10"}},
	} {
		got := valueWritesOf(t, python.GetLanguage(), pythonBindingSyntax, tc.src)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %s\n want %s", tc.name, strings.Join(got, " | "), strings.Join(tc.want, " | "))
		}
	}
}

// A star import is no write of one name: it may rebind any.
func TestValueMutationsStarImport(t *testing.T) {
	src := "A = 'a'\nfrom lib import *\n"
	c := collectValueWrites(parseValueSource(t, python.GetLanguage(), src), []byte(src), pythonBindingSyntax)
	if len(c.writes) != 1 || !slices.Equal(c.rebinds, []uint32{24}) {
		t.Errorf("writes = %d, rebinds = %v", len(c.writes), c.rebinds)
	}
}

func TestValueMutationsNode(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"a name given another name", "const A = ['a'];\nconst B = A;\n", []string{"declare A@1:7 = ['a']", "declare B@2:7", "mutate A@2:11"}},
		{"an assignment", "A = ['a'];\nA.k = 1;\n[B, C.d] = pair();\nfor (D of items) {}\n",
			[]string{"assign A@1:1 = ['a']", "mutate A@2:1", "mutate B@3:2", "mutate C@3:5", "mutate D@4:6"}},
		{"writes into a value", "A.push(1);\nA[0] = 1;\nA += 'a';\nA++;\ndelete A.k;\nObject.assign(A, B);\nReflect.set(A.b, 'k', 1);\nObject.defineProperty(A, 'k', {});\n",
			[]string{"mutate A@1:1", "mutate A@2:1", "mutate A@3:1", "mutate A@4:1", "mutate A@5:8", "mutate A@6:15", "mutate A@7:13", "mutate A@8:23"}},
	} {
		got := valueWritesOf(t, typescript.GetLanguage(), nodeBindingSyntax, tc.src)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %s\n want %s", tc.name, strings.Join(got, " | "), strings.Join(tc.want, " | "))
		}
	}
}
