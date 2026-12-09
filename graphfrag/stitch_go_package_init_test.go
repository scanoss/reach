// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

func TestGoSignaturePackage(t *testing.T) {
	for sig, want := range map[string]string{
		"cosmossdk.io/math.FormatDec":        "cosmossdk.io/math",
		"cosmossdk.io/math.(LegacyDec).Quo":  "cosmossdk.io/math",
		"example.com/lib.(*checker).commit":  "example.com/lib",
		"cosmossdk.io/math.<init:dec#2>":     "cosmossdk.io/math",
		"cosmossdk.io/math.<varinit:dec>":    "cosmossdk.io/math",
		"gopkg.in/yaml.v3.Unmarshal":         "gopkg.in/yaml.v3",
		"gopkg.in/yaml.v3.(*Decoder).Decode": "gopkg.in/yaml.v3",
		"main.main":                          "main",
	} {
		if got := goSignaturePackage(sig); got != want {
			t.Errorf("goSignaturePackage(%q) = %q, want %q", sig, got, want)
		}
	}
	if pkg, ok := goInitializerPackage("gopkg.in/yaml.v3.<init:yaml#1>"); !ok || pkg != "gopkg.in/yaml.v3" {
		t.Errorf("goInitializerPackage = %q, %v", pkg, ok)
	}
	if _, ok := goInitializerPackage("example.com/lib.(*T).init"); ok {
		t.Error("a method named init is no package initializer")
	}
}

func goInitTestFragment(key ComponentKey, imports map[string][]string, sigs ...string) Fragment {
	f := Fragment{Component: key, GraphAlgoVersion: GraphAlgoVersionGo, GoImports: imports}
	for _, s := range sigs {
		f.Functions = append(f.Functions, Function{Signature: s})
	}
	return f
}

// A program links the import closure of its packages: a name_only guess that
// enters a package outside it (runc's CLI package main, GO-2021-0070) does
// not run that package's initializers. A package that declares a function
// named main stays linked when imported (gopacket/layers' gen2.go generator).
func TestKeepLinkedGoPackageInits(t *testing.T) {
	root := ComponentKey{Purl: "pkg:generic/project"}
	dep := ComponentKey{Purl: "pkg:golang/example.com/dep", Version: "v1.0.0"}
	fragments := map[ComponentKey]Fragment{
		root: goInitTestFragment(root, map[string][]string{"app": {"fmt", "example.com/dep/a"}}, "app.main"),
		dep: goInitTestFragment(dep, map[string][]string{
			"example.com/dep/a": {"example.com/dep/b"},
			"example.com/dep/b": nil,
			"example.com/dep":   {"example.com/dep/c"},
		},
			"example.com/dep/a.<init:a#1>", "example.com/dep/a.main",
			"example.com/dep/b.<varinit:b>",
			"example.com/dep.<varinit:start>", "example.com/dep.main",
			"example.com/dep/c.<init:c#1>",
		),
	}
	closure := []ComponentKey{root, dep}
	inits := indexGoPackageInits(closure, fragments)
	keepLinkedGoPackageInits(inits, root, closure, fragments)
	got := make(map[string]bool)
	for id := range inits {
		got[id.pkg] = true
	}
	want := map[string]bool{"example.com/dep/a": true, "example.com/dep/b": true}
	if len(got) != len(want) || !got["example.com/dep/a"] || !got["example.com/dep/b"] {
		t.Errorf("linked inits = %v, want %v", got, want)
	}

	// A fragment that records no imports leaves the closure unknown: every
	// initializer stays.
	unknown := fragments[dep]
	unknown.GoImports = nil
	fragments[dep] = unknown
	inits = indexGoPackageInits(closure, fragments)
	keepLinkedGoPackageInits(inits, root, closure, fragments)
	if len(inits) != 4 {
		t.Errorf("without imports %d packages keep initializers, want 4", len(inits))
	}
}

func TestGoPackageImports(t *testing.T) {
	functions := []Function{
		{Signature: "example.com/m/a.F", FilePath: "a/f.go"},
		{Signature: "example.com/m.G", FilePath: "g.go"},
	}
	imports := map[string][]GraphFragmentImport{
		"a/f.go":     {{Module: "fmt"}},
		"a/types.go": {{Module: "example.com/x"}},
		"g.go":       {{Module: "example.com/m/a"}},
		"b/types.go": {{Module: "example.com/y"}},
	}
	got := goPackageImports("example.com/m", functions, imports)
	for pkg, want := range map[string][]string{
		"example.com/m/a": {"fmt", "example.com/x"},
		"example.com/m":   {"example.com/m/a"},
		"example.com/m/b": {"example.com/y"},
	} {
		if !sameStrings(got[pkg], want) {
			t.Errorf("imports of %s = %v, want %v", pkg, got[pkg], want)
		}
	}
	if !goImportsRecorded(&GraphFragmentExport{SchemaVersion: "graph-fragment-1.41"}) || goImportsRecorded(&GraphFragmentExport{SchemaVersion: "graph-fragment-1.31"}) {
		t.Error("graph-fragment-1.32+ records Go imports, older schemas do not")
	}
}

func sameStrings(a, b []string) bool {
	seen := make(map[string]int)
	for _, s := range a {
		seen[s]++
	}
	for _, s := range b {
		seen[s]--
	}
	for _, n := range seen {
		if n != 0 {
			return false
		}
	}
	return len(a) == len(b)
}
