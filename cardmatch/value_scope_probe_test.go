// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch_test

import "testing"

// A name that is not a variable read where the argument is (an attribute,
// a comprehension variable, a keyword) never takes the literal of a file
// variable of the same name.
func TestValuesNamesNotReadAsVariablesPython(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"comprehension variable shadows a file name", `from acme import Worker

y = "file"

def f(items):
    return Worker(command="x", args=[[y for y in items]])
`, []string{pyArgs(6, `[{"$expr":"[y for y in items]"}]`, "")}},
		{"attribute named like a file name", `from acme import Worker

y = ["file"]

def f(obj):
    return Worker(command="x", args=[obj.y])
`, []string{pyArgs(6, `[{"$expr":"obj.y"}]`, "")}},
		{"comprehension variable as the argument", `from acme import Worker

y = ["file"]

def f(items):
    return Worker(command="x", args=[y for y in items])
`, []string{pyArgs(6, "", "[y for y in items]")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": tc.src}), tc.want...)
		})
	}
}
