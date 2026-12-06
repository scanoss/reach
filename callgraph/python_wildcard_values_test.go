// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"testing"
)

// wildcardArgument returns what the call to callee inside function passes at
// index: the value a fold resolved, "" when it passes none.
func wildcardArgument(t *testing.T, graph *CallGraph, function, callee string, index int) string {
	t.Helper()
	for _, fn := range graph.Functions {
		if fn.ID.Name != function || fn.ID.Type != "" {
			continue
		}
		for _, call := range fn.Calls {
			if call.Callee.Name != callee || index >= len(call.ArgumentSources) {
				continue
			}
			for _, node := range call.ArgumentSources[index] {
				if node.Type == sourceNodeValue {
					return node.Value
				}
			}
			return ""
		}
	}
	t.Fatalf("no call to %s in %s", callee, function)
	return ""
}

// A class a module binds through `from .loader import *` (pyyaml's
// yaml/__init__.py) is passed by its public name, the module that binds it,
// as an explicit import would be. A name no starred module defines, a
// lower-case module variable, and a name the module binds itself pass
// nothing.
func TestPythonWildcardImportedClassArguments(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	files := map[string]string{
		"yaml/__init__.py": `from .loader import *
from .dumper import *

def load(stream, Loader=None):
    return Loader(stream).get_single_data()

def safe_load(stream):
    return load(stream, SafeLoader)

def full_load(stream):
    return load(stream, FullLoader)

def missing(stream):
    return load(stream, NoSuchLoader)

def variable(stream):
    return load(stream, default_loader)

Rebound = None

def rebound(stream):
    return load(stream, Rebound)
`,
		"yaml/loader.py": `__all__ = ['SafeLoader', 'FullLoader', 'Rebound', 'default_loader']

class SafeLoader:
    def __init__(self, stream):
        self.stream = stream

class FullLoader:
    def __init__(self, stream):
        self.stream = stream

class Rebound:
    def __init__(self, stream):
        self.stream = stream

default_loader = FullLoader
`,
		"yaml/dumper.py": `class SafeDumper:
    def __init__(self, stream):
        self.stream = stream
`,
	}
	for rel, src := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := NewBuilderForEcosystem(ecosystemPython, NewPythonParser()).BuildFromDirectories([]PackageDir{{Dir: dir}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for function, want := range map[string]string{
		"safe_load": "yaml.SafeLoader",
		"full_load": "yaml.FullLoader",
		"missing":   "",
		"variable":  "",
		"rebound":   "",
	} {
		if got := wildcardArgument(t, graph, function, "load", 1); got != want {
			t.Errorf("%s passes %q to load, want %q", function, got, want)
		}
	}
}
