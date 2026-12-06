// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The module directive of a go.mod may quote its path and carry a trailing
// comment (gopkg.in/yaml.v3 declares `module "gopkg.in/yaml.v3"`). The path
// that names the module's packages is the unquoted one its importers write.
func TestGoParser_NestedModulePathParsesTheModuleDirective(t *testing.T) {
	cases := []struct {
		name  string
		gomod string
		want  string
	}{
		{"plain", "module example.com/plain\n\ngo 1.21\n", "example.com/plain"},
		{"quoted", "module \"gopkg.in/yaml.v3\"\n", "gopkg.in/yaml.v3"},
		{"trailing comment", "module example.com/commented // the module\n", "example.com/commented"},
		{"quoted with comment", "// header\nmodule \"example.com/both.v2\" // comment\n", "example.com/both.v2"},
		{"no module line", "go 1.21\n\nrequire example.com/dep v1.0.0\n", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(tc.gomod), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := NewGoParser().NestedModulePath(dir); got != tc.want {
				t.Errorf("NestedModulePath = %q, want %q", got, tc.want)
			}
		})
	}
	if got := NewGoParser().NestedModulePath(t.TempDir()); got != "" {
		t.Errorf("NestedModulePath without a go.mod = %q, want empty", got)
	}
}

// A module unpacked below the scan root whose go.mod quotes its path keys its
// functions, method receivers and calls by the unquoted path.
func TestGoBuilder_QuotedModulePathKeysWithoutQuotes(t *testing.T) {
	root := t.TempDir()
	moduleDir := filepath.Join(root, "example.com", "quoted.v2@v2.0.0")
	if err := os.MkdirAll(moduleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(moduleDir, "go.mod"): "module \"example.com/quoted.v2\"\n",
		filepath.Join(moduleDir, "quoted.go"): `package quoted

type T struct{}

func (t *T) M() string { return "m" }

func F() string {
	return (&T{}).M()
}
`,
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := NewBuilder(NewGoParser()).BuildFromDirectories([]PackageDir{{Dir: root, ImportPath: "workspace"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	for id := range graph.Functions {
		if strings.Contains(id, `"`) {
			t.Errorf("function key %q carries a quote", id)
		}
	}
	for _, want := range []string{"example.com/quoted.v2.F", "example.com/quoted.v2.(*T).M"} {
		if graph.Functions[want] == nil {
			t.Errorf("no function %q in the graph", want)
		}
	}
}
