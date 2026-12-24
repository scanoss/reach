// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/reach/cpreproc"
)

// linkedChain builds the C and C++ graphs of files, links them and returns the
// first chain to the function named target: its root kind, then its functions.
func linkedChain(t *testing.T, files map[string]string, target string) string {
	t.Helper()
	dir := t.TempDir()
	byEcosystem := map[string][]string{}
	for name, src := range files {
		file := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
		eco := ecosystemC
		if filepath.Ext(name) == ".cpp" {
			eco = ecosystemCPP
		}
		byEcosystem[eco] = append(byEcosystem[eco], file)
	}
	graphs := []*CallGraph{nil}
	for eco, list := range byEcosystem {
		g, err := NewBuilderForEcosystem(eco, NewParserForEcosystem(eco)).
			BuildFromDirectories([]PackageDir{{Dir: dir, ImportPath: "app", IncludeFiles: list}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		graphs = append(graphs, g)
	}
	macros, err := cpreproc.FunctionMacrosInDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	graph := LinkNative(macros, graphs...)
	user := map[string]bool{}
	var id FunctionID
	for _, fn := range graph.Functions {
		user[fn.ID.Package] = true
		if fn.ID.Name == target {
			id = fn.ID
		}
	}
	tracer := NewTracer(graph, "/")
	tracer.SetProjectRoot(dir)
	trace := tracer.TraceBackCondensed(id, user, 64, 1)
	if len(trace.Chains) == 0 {
		return ""
	}
	names := []string{string(trace.Chains[0].RootKind)}
	for _, step := range trace.Chains[0].Steps {
		names = append(names, step.Function.Name)
	}
	return strings.Join(names, " ")
}

func TestLinkNative(t *testing.T) {
	const (
		decode  = "static int copy(const char *b, int n) {\n\treturn n + b[0];\n}\nint zed_decode(const char *b, int n) {\n\treturn copy(b, n);\n}\n"
		program = "int zed_decode(const char *b, int n);\nint main(int argc, char **argv) {\n\treturn zed_decode(argv[1], argc);\n}\n"
	)
	for name, tc := range map[string]struct {
		files  map[string]string
		target string
		want   string
	}{
		"a C call into another directory": {
			map[string]string{"lib/zed.c": decode, "src/main.c": program}, "copy", "main main zed_decode copy",
		},
		"a C++ call of a C function": {
			map[string]string{
				"lib/zed.c": decode,
				"src/main.cpp": "extern \"C\" int zed_decode(const char *b, int n);\nnamespace app {\nint run(const char *b, int n) {\n\treturn zed_decode(b, n);\n}\n}\n" +
					"int main(int argc, char **argv) {\n\treturn app::run(argv[1], argc);\n}\n",
			}, "copy", "main main run zed_decode copy",
		},
		"a call through a macro": {
			map[string]string{
				"lib/zed.c":  decode,
				"src/main.c": "#define ZED(b, n) check(zed_decode((b), (n)))\nint main(int argc, char **argv) {\n\treturn ZED(argv[1], argc);\n}\n",
			}, "copy", "main main zed_decode copy",
		},
		"two definitions of the name": {
			map[string]string{"lib/zed.c": decode, "other/zed.c": "int zed_decode(const char *b, int n) {\n\treturn 0;\n}\n", "src/main.c": program}, "copy", "no_callers zed_decode copy",
		},
		"a definition the caller's directory has": {
			map[string]string{"lib/zed.c": decode, "src/zed.c": "int zed_decode(const char *b, int n) {\n\treturn 0;\n}\n", "src/main.c": program}, "copy", "no_callers zed_decode copy",
		},
		"a static of another file": {
			map[string]string{
				"lib/zed.c":  "static int zed_decode(const char *b, int n) {\n\treturn 0;\n}\nint zed_run(void) {\n\treturn zed_decode(0, 0);\n}\n",
				"src/main.c": program,
			}, "zed_decode", "",
		},
	} {
		t.Run(name, func(t *testing.T) {
			if got := linkedChain(t, tc.files, tc.target); got != tc.want {
				t.Errorf("chain %q, want %q", got, tc.want)
			}
		})
	}
}
