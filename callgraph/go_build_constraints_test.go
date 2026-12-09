// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"path/filepath"
	"slices"
	"testing"
)

func buildGoModule(t *testing.T, files map[string]string) *CallGraph {
	t.Helper()
	root := writePythonTree(t, files)
	graph, err := NewBuilderForEcosystem("go", NewGoParser()).BuildFromDirectories([]PackageDir{{Dir: root, ImportPath: "example.com/tags"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	return graph
}

// goCallSites lists every call of the graph as "<declaring file>:<callee>",
// the file a finding on the call is reported in.
func goCallSites(graph *CallGraph) []string {
	var out []string
	for _, fn := range graph.Functions {
		for _, call := range fn.Calls {
			out = append(out, filepath.Base(fn.FilePath)+":"+call.Callee.String())
		}
	}
	slices.Sort(out)
	return out
}

const goTagsMain = "package main\n\nfunc main() { digest(nil) }\n"

func goTagsVariant(constraint, call string) string {
	return "//go:build " + constraint + "\n\npackage main\n\nimport \"example.com/zork\"\n\nfunc digest(b []byte) { zork." + call + "(b) }\n"
}

// A file whose //go:build line no toolchain the module's go directive allows
// can satisfy is not part of the build: go1.20 holds for every toolchain that
// builds a go 1.23 module, so a !go1.20 file is never compiled.
func TestGoBuildConstraintFalseForTheModuleIsSkipped(t *testing.T) {
	t.Parallel()

	graph := buildGoModule(t, map[string]string{
		"go.mod":  "module example.com/tags\n\ngo 1.23\n",
		"main.go": goTagsMain,
		"old.go":  goTagsVariant("!go1.20", "Plugh"),
		"new.go":  goTagsVariant("go1.20", "Xyzzy"),
	})
	want := []string{"main.go:example.com/tags.digest", "new.go:example.com/zork.Xyzzy"}
	if got := goCallSites(graph); !slices.Equal(got, want) {
		t.Errorf("call sites %v, want %v", got, want)
	}
}

// A constraint the scan cannot decide (a GOOS or GOARCH, a custom tag, a
// release newer than the go directive, no go directive at all) keeps every
// variant, each a declaration of its own file and each reached from the
// callers of the name.
func TestGoBuildVariantsKeepTheirOwnFile(t *testing.T) {
	t.Parallel()

	for name, tc := range map[string]struct{ gomod, a, b string }{
		"architecture":         {"module example.com/tags\n\ngo 1.23\n", "amd64", "!amd64"},
		"custom tag":           {"module example.com/tags\n\ngo 1.23\n", "purego", "!purego"},
		"release after go.mod": {"module example.com/tags\n\ngo 1.23\n", "go1.30", "!go1.30"},
		"no go directive":      {"module example.com/tags\n", "!go1.20", "go1.20"},
		"version or os":        {"module example.com/tags\n\ngo 1.23\n", "!go1.20 || linux", "go1.20 && !linux"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			graph := buildGoModule(t, map[string]string{
				"go.mod":  tc.gomod,
				"main.go": goTagsMain,
				"a.go":    goTagsVariant(tc.a, "Plugh"),
				"b.go":    goTagsVariant(tc.b, "Xyzzy"),
			})
			want := []string{"a.go:example.com/zork.Plugh", "b.go:example.com/zork.Xyzzy", "main.go:example.com/tags.digest"}
			if got := goCallSites(graph); !slices.Equal(got, want) {
				t.Fatalf("call sites %v, want %v", got, want)
			}
			for key, fn := range graph.Functions {
				if fn.ID.Name == "digest" && !reachedFrom(graph, key, "main") {
					t.Errorf("%s (%s) is not reached from main; callers %v", key, filepath.Base(fn.FilePath), graph.Callers[key])
				}
			}
		})
	}
}
