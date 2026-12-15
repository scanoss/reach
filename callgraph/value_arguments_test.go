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
// `call@line arg<i> text@line:col name=text@line:col ...`: the argument's own
// literal first, a name whose value is not known as `name=?`.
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
						if held.Location == nil {
							parts = append(parts, held.Name+"=?")
							continue
						}
						parts = append(parts, fmt.Sprintf("%s=%s@%d:%d", held.Name, held.Value, held.Location.Line, held.Location.Column))
					}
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
    lib.go(OPTS, local, [1, PKG], name="n", **OPTS)
    def inner():
        lib.go(local, SEEN, flag)
    if flag:
        SEEN["k"] = 2
`)
	want := []string{
		`go@10 arg0 @10:16 local=["x"]@7:13`,
		`go@10 arg1 @10:23 SEEN=?`,
		`go@8 arg0 @8:12 OPTS={"args": ARGS}@4:8 ARGS=["-y", PKG]@3:8 PKG="p"@2:7`,
		`go@8 arg1 @8:18 local=["x"]@7:13`,
		`go@8 arg2 [1, PKG]@8:25 PKG="p"@2:7`,
		`go@8 arg4 @8:45 OPTS={"args": ARGS}@4:8 ARGS=["-y", PKG]@3:8 PKG="p"@2:7`,
	}
	for _, on := range []bool{false, true} {
		analysis, err := NewPythonParser(WithValueBindings(on)).parseFile(path, "app")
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
export function run(url: string) {
  go({ ...BASE, far: { url } }, ARGS!);
  return new Pool({ servers: BASE } as const);
}
`)
	want := []string{
		`<init>@6 arg0 { servers: BASE }@6:19 BASE={ math: { command: "npx", args: ARGS } }@3:14 ARGS=["-y", "p"]@2:14`,
		`go@5 arg0 { ...BASE, far: { url } }@5:6 BASE={ math: { command: "npx", args: ARGS } }@3:14 ARGS=["-y", "p"]@2:14`,
		`go@5 arg1 @5:33 ARGS=["-y", "p"]@2:14`,
	}
	for _, on := range []bool{false, true} {
		analysis, err := NewNodeParser(WithValueBindings(on)).ParseFile(path, "app")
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
	analysis, err := NewNodeParser(WithValueBindings(true)).ParseFile(path, "app")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := literalArguments(analysis), []string{`go@4 arg0 @4:4 A=?`, `go@4 arg1 ["b"]@4:7`}; !slices.Equal(got, want) {
		t.Errorf("literal arguments = %q, want %q", got, want)
	}
}
