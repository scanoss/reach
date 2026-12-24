// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// frameworkCase is one small application of testdata/entry_points_*.txt:
//
//	=== name
//	want <function or Type.function> <catalog rule, framework_entry, main, or - for no entry point>
//	--- file
//	source
type frameworkCase struct {
	name  string
	files map[string]string
	want  map[string]string
}

func readFrameworkCases(t *testing.T, file string) []frameworkCase {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", file))
	if err != nil {
		t.Fatal(err)
	}
	var cases []frameworkCase
	path := ""
	for line := range strings.Lines(string(data)) {
		if name, ok := strings.CutPrefix(line, "=== "); ok {
			cases = append(cases, frameworkCase{name: strings.TrimSpace(name), files: map[string]string{}, want: map[string]string{}})
			path = ""
			continue
		}
		current := &cases[len(cases)-1]
		if name, ok := strings.CutPrefix(line, "--- "); ok {
			path = strings.TrimSpace(name)
			current.files[path] = ""
		} else if path == "" {
			fields := strings.Fields(line)
			current.want[fields[1]] = fields[2]
		} else {
			current.files[path] += line
		}
	}
	return cases
}

// Every framework of the Java and C# catalogs, in the ways its documentation
// writes an entry point, and the methods next to one that are none.
func TestFrameworkEntryPoints(t *testing.T) {
	t.Parallel()
	languages := []struct {
		file, program, source, user string
		ecosystem                   string
		parser                      func() Parser
	}{
		{"entry_points_java.txt", "Main0.java", "package app;\npublic class Main0 { public static void main(String[] a) { } }\n", "app", "java", func() Parser { return NewJavaParser() }},
		{"entry_points_csharp.txt", "Program0.cs", "namespace Acme { public class Program0 { public static void Main(string[] a) { } } }\n", "Acme", ecosystemCSharp, func() Parser { return NewCSharpParser() }},
	}
	for _, language := range languages {
		for _, tc := range readFrameworkCases(t, language.file) {
			t.Run(language.ecosystem+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				tc.files[language.program] = language.source
				builder := NewBuilderForEcosystem(language.ecosystem, language.parser())
				dir := PackageDir{Dir: writePythonTree(t, tc.files)}
				if language.ecosystem == ecosystemCSharp {
					dir.ImportPath = language.user
				}
				graph, err := builder.BuildFromDirectories([]PackageDir{dir}, nil)
				if err != nil {
					t.Fatal(err)
				}
				tracer := NewTracer(graph, builder.PackageSeparator())
				user := map[string]bool{language.user: true}
				for name, want := range tc.want {
					var got []string
					for _, decl := range graph.Functions {
						base := BaseFunctionName(decl.ID.Name)
						if name != base && name != decl.ID.Type+"."+base {
							continue
						}
						if mark, ok := tracer.EntryPoint(decl, user); !ok {
							got = append(got, "-")
						} else if mark.Rule != "" {
							got = append(got, mark.Rule)
						} else {
							got = append(got, string(mark.Kind))
						}
					}
					if !slices.Contains(got, want) || (want == "-" && slices.ContainsFunc(got, func(g string) bool { return g != "-" })) {
						t.Errorf("%s: got %v, want %s", name, got, want)
					}
				}
			})
		}
	}
}
