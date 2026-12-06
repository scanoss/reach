// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
)

// A Go module whose go.mod quotes its path (gopkg.in/yaml.v3 declares
// `module "gopkg.in/yaml.v3"`) is mined into a fragment keyed by the unquoted
// path, the one importers and cards write, so a card target resolves in it.
func TestQuotedGoModulePathFragmentResolvesCardTargets(t *testing.T) {
	root := t.TempDir()
	moduleDir := filepath.Join(root, "example.com", "quoted.v2@v2.0.0")
	if err := os.MkdirAll(moduleDir, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		filepath.Join(moduleDir, "go.mod"): "module \"example.com/quoted.v2\" // quoted, as gopkg.in modules do\n\ngo 1.21\n",
		filepath.Join(moduleDir, "quoted.go"): `package quoted

import "strings"

type T struct{}

func (t *T) M(s string) string { return strings.ToUpper(s) }

func F(s string) string {
	return (&T{}).M(s)
}
`,
	}
	for path, content := range files {
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	parser := callgraph.NewParserForEcosystem(fragbuild.EcosystemGo)
	graph, err := callgraph.NewBuilderForEcosystem(fragbuild.EcosystemGo, parser).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: root, ImportPath: "workspace"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	export := fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: fragbuild.EcosystemGo, ProjectRoot: root})
	data, err := json.Marshal(export)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `\"example.com/quoted.v2\"`) {
		t.Fatalf("the fragment spells the module path with its quotes: %s", data)
	}

	keys := map[string]gf.GraphFragmentFunction{}
	for _, fn := range export.Functions {
		keys[fn.Key] = fn
	}
	for _, want := range []string{"example.com/quoted.v2.F", "example.com/quoted.v2.(*T).M"} {
		fn, ok := keys[want]
		if !ok {
			t.Fatalf("no function %q in the fragment; functions %v", want, keys)
		}
		if !strings.HasPrefix(fn.CanonicalSignature, "example.com/quoted.v2.") {
			t.Errorf("%s canonical signature = %q", want, fn.CanonicalSignature)
		}
	}
	if len(export.InternalEdges) == 0 || len(export.ExternalCalls) == 0 {
		t.Fatalf("got %d internal edges and %d external calls, want F -> M and M -> strings.ToUpper",
			len(export.InternalEdges), len(export.ExternalCalls))
	}

	lib := ComponentKey{Purl: "pkg:golang/example.com/quoted.v2", Version: "v2.0.0"}
	frag, err := gf.DecodeFragment(lib, data)
	if err != nil {
		t.Fatal(err)
	}
	card := &Card{RuleID: RuleIDPrefix + "GHSA-q", Advisory: "GHSA-q", PURL: lib.Purl, Targets: []Target{
		{Function: "example.com/quoted.v2.F", Role: RoleTrigger},
		{Function: "example.com/quoted.v2.(*T).M", Role: RoleRootCause},
	}}
	got := Annotate(frag, []*Card{card})
	if len(got.Unresolved) != 0 || len(got.Resolved) != 2 {
		t.Fatalf("resolved %+v, unresolved %+v; want both targets resolved", got.Resolved, got.Unresolved)
	}
}
