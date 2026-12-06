// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/callgraph"
)

// An argument that names what a module-level import binds is a constant: its
// value is the qualified name, whatever alias the file imported it under. A
// parameter or local of the same name keeps its own provenance.
func TestPythonImportedNameArgumentsResolve(t *testing.T) {
	dir := t.TempDir()
	src := `import yaml
import yaml as y
from yaml import FullLoader
from yaml import SafeLoader as SL


def attr(f):
    return yaml.load(f, Loader=yaml.FullLoader)


def aliased_module(f):
    return y.load(f, y.UnsafeLoader)


def from_import(f):
    return yaml.load(f, Loader=FullLoader)


def from_alias(f):
    return yaml.load(f, Loader=SL)


def parameter(f, FullLoader):
    return yaml.load(f, Loader=FullLoader)


def local(f):
    FullLoader = make()
    return yaml.load(f, Loader=FullLoader)


def module_variable(f):
    return yaml.load(f, Loader=yaml.default_loader)


def unbound(f):
    return yaml.load(f, Loader=Unknown)
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	parser := callgraph.NewParserForEcosystem(EcosystemPython)
	graph, err := callgraph.NewBuilderForEcosystem(EcosystemPython, parser).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "app"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := Build(Input{Graph: graph, Ecosystem: EcosystemPython, RootModule: "app", ProjectRoot: dir})
	got := map[string]string{}
	for _, c := range out.ExternalCalls {
		if c.MethodName != "load" || c.EntryCall == nil {
			continue
		}
		for _, p := range c.EntryCall.Parameters {
			if p.ParameterIndex == 1 {
				got[c.CallerKey] = p.ResolvedValue
			}
		}
	}
	want := map[string]string{
		"app.app.attr":            "yaml.FullLoader",
		"app.app.aliased_module":  "yaml.UnsafeLoader",
		"app.app.from_import":     "yaml.FullLoader",
		"app.app.from_alias":      "yaml.SafeLoader",
		"app.app.parameter":       "",
		"app.app.local":           "",
		"app.app.module_variable": "",
		"app.app.unbound":         "",
	}
	for caller, w := range want {
		if g, ok := got[caller]; !ok || g != w {
			t.Errorf("%s: resolved value %q (seen %v), want %q", caller, g, ok, w)
		}
	}
}
