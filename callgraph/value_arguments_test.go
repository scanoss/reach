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

// literalArguments are the LITERAL nodes of every call of the file, as
// `call@line arg<i> text@line:col value`.
func literalArguments(analysis *FileAnalysis) []string {
	var out []string
	for i := range analysis.Functions {
		for _, call := range analysis.Functions[i].Calls {
			for k, slot := range call.ArgumentSources {
				for _, n := range slot {
					if n.Type != sourceNodeLiteral {
						continue
					}
					parts := []string{fmt.Sprintf("%s@%d arg%d %s@%d:%d", call.Callee.Name, call.Line, k, n.Value, n.Location.Line, n.Location.Column), string(n.Literal)}
					out = append(out, strings.Join(parts, " "))
				}
			}
		}
	}
	slices.Sort(out)
	return out
}

func TestLiteralArgumentsPython(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.py")
	writeTestFile(t, path, `import lib
PKG = "p"
ARGS = ["-y", PKG]
OPTS = {"args": ARGS}
SEEN = {"k": 1}
def run(flag):
    local = ["x"]
    lib.go(PKG, local, [1, PKG], name="n", **OPTS)
    def inner():
        lib.go(PKG, SEEN, flag)
    if flag:
        SEEN["k"] = 2
`)
	want := []string{
		`go@10 arg0 PKG@10:16 "p"`,
		`go@10 arg1 SEEN@10:21 {"expr":"SEEN"}`,
		`go@8 arg0 PKG@8:12 "p"`,
		`go@8 arg1 local@8:17 {"list":[{"v":"x","l":7,"c":14}]}`,
		`go@8 arg2 [1, PKG]@8:24 {"list":[{"v":{"num":"1"},"l":8,"c":25},{"v":"p","l":8,"c":28,"t":"PKG"}]}`,
		`go@8 arg4 **OPTS@8:46 {"map":[{"k":"args","v":{"list":[{"v":"-y","l":3,"c":9},{"v":"p","l":3,"c":15,"t":"PKG"}]},"l":4,"c":9,"t":"ARGS"}]}`,
	}
	for _, on := range []bool{false, true} {
		analysis, err := NewPythonParser(WithArgumentLiterals(on)).parseFile(path, "app")
		if err != nil {
			t.Fatal(err)
		}
		got := literalArguments(analysis)
		if on && !slices.Equal(got, want) {
			t.Errorf("literal arguments:\n got  %s\n want %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
		}
		if !on && len(got) != 0 {
			t.Errorf("without the option: %q", got)
		}
	}
}

func TestLiteralArgumentsNode(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.ts")
	writeTestFile(t, path, `import { go, Pool } from "lib";
const ARGS = ["-y", "p"];
const BASE = { math: { command: "npx", args: ARGS } };
const NAME = "n";
export function run(url: string) {
  go({ ...BASE, far: { url } }, NAME!);
  return new Pool({ name: NAME } as const);
}
`)
	want := []string{
		`<init>@7 arg0 { name: NAME } as const@7:19 {"map":[{"k":"name","v":"n","l":7,"c":21,"t":"NAME"}]}`,
		`go@6 arg0 { ...BASE, far: { url } }@6:6 {"map":[{"k":"math","v":{"map":[{"k":"command","v":"npx","l":3,"c":24},{"k":"args","v":{"list":[{"v":"-y","l":2,"c":15},{"v":"p","l":2,"c":21}]},"l":3,"c":40,"t":"ARGS"}]},"l":3,"c":16,"t":"{ command: \"npx\", args: ARGS }"},{"k":"far","v":{"map":[{"k":"url","v":{"expr":"url"},"l":6,"c":24,"t":"url"}]},"l":6,"c":17,"t":"{ url }"}]}`,
		`go@6 arg1 NAME!@6:33 "n"`,
	}
	for _, on := range []bool{false, true} {
		analysis, err := NewNodeParser(WithArgumentLiterals(on)).ParseFile(path, "app")
		if err != nil {
			t.Fatal(err)
		}
		got := literalArguments(analysis)
		if on && !slices.Equal(got, want) {
			t.Errorf("literal arguments:\n got  %s\n want %s", strings.Join(got, "\n      "), strings.Join(want, "\n      "))
		}
		if !on && len(got) != 0 {
			t.Errorf("without the option: %q", got)
		}
	}
}

// A file that runs code from text resolves no name.
func TestLiteralArgumentsDynamic(t *testing.T) {
	path := filepath.Join(t.TempDir(), "app.ts")
	writeTestFile(t, path, "import { go } from \"lib\";\nconst A = [\"a\"];\neval(code);\ngo(A, [\"b\"]);\n")
	analysis, err := NewNodeParser(WithArgumentLiterals(true)).ParseFile(path, "app")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := literalArguments(analysis), []string{`go@4 arg0 A@4:4 {"expr":"A"}`, `go@4 arg1 ["b"]@4:7 {"list":[{"v":"b","l":4,"c":8}]}`}; !slices.Equal(got, want) {
		t.Errorf("literal arguments = %q, want %q", got, want)
	}
}
