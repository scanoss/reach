// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"strings"
	"testing"

	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

func TestValueWritesNode(t *testing.T) {
	for _, tc := range []struct {
		name, src string
		want      []string
	}{
		{"a literal of each kind", "const A = ['a'];\nlet B = { k: 1 };\nvar C = 'text';\nconst D = `text`;\n",
			[]string{"declare A@1:7 = ['a']", "declare B@2:5 = { k: 1 }", "declare C@3:5 = 'text'", "declare D@4:7 = `text`"}},
		{"a literal behind a wrapper", "const A = ['a'] as const;\nconst B = ({ k: 1 } satisfies Options);\nconst C = ['c']!;\n",
			[]string{"declare A@1:7 = ['a']", "declare B@2:7 = { k: 1 }", "declare C@3:7 = ['c']"}},
		{"names bound without a value", "const { A: B, C } = load();\nconst [D] = load();\nimport E, { F as G } from 'lib';\nimport * as H from 'lib';\n",
			[]string{"declare B@1:12", "declare C@1:15", "declare D@2:8", "declare E@3:8", "declare G@3:18", "declare H@4:13"}},
		{"the scope of a declaration", "function f(a) {\n  var B = 'b';\n  if (a) {\n    let C = 'c';\n    var D = 'd';\n  }\n  for (const E of a) {}\n  try {} catch (F) {}\n}\n",
			[]string{"declare f@1:10", "declare a@1:12 in function_declaration", "declare B@2:7 in function_declaration = 'b'", "declare C@4:9 in statement_block = 'c'",
				"declare D@5:9 in function_declaration = 'd'", "declare E@7:14 in for_in_statement", "declare F@8:17 in catch_clause"}},
	} {
		got := valueWritesOf(t, typescript.GetLanguage(), nodeBindingSyntax, tc.src)
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %s\n want %s", tc.name, strings.Join(got, " | "), strings.Join(tc.want, " | "))
		}
	}
}
