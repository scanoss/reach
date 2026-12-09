// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/scanoss/reach/skip"
)

// writeGoStdTree writes a miniature GOROOT/src under dir: `module std`, a
// package calling another, and one calling vendored golang.org/x code.
func writeGoStdTree(t *testing.T, dir string) {
	t.Helper()
	files := map[string]string{
		"go.mod": "module std\n\ngo 1.25\n",
		"net/textproto/reader.go": `package textproto

func TrimString(s string) string { return s }
`,
		"net/mail/message.go": `package mail

import "net/textproto"

func ParseAddress(address string) string {
	return textproto.TrimString(address)
}
`,
		"vendor/golang.org/x/net/idna/idna.go": `package idna

func ToASCII(s string) (string, error) { return s, nil }
`,
		"net/http/request.go": `package http

import "golang.org/x/net/idna"

func idnaASCII(v string) (string, error) {
	return idna.ToASCII(v)
}
`,
	}
	for rel, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// The standard library is mined from GOROOT/src, whose go.mod declares
// `module std`. Its packages are named as importers spell them (net/mail, not
// std/net/mail), whether the tree is the scan root or sits below it, and a
// vendored golang.org/x import resolves to the vendored package, as the go
// command resolves it.
func TestGoBuilder_StandardLibraryTree(t *testing.T) {
	for _, tc := range []struct {
		name, sub, importPath string
	}{
		{name: "scan root", sub: "", importPath: "std"},
		{name: "nested", sub: "go/src", importPath: ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeGoStdTree(t, filepath.Join(root, filepath.FromSlash(tc.sub)))

			// The miner scans the tree with --no-default-exclusions: vendor/,
			// go/build and go/doc are packages of the standard library.
			builder := NewBuilder(NewGoParser())
			builder.SetSkipMatcher(skip.NewMatcher(nil, false))
			graph, err := builder.BuildFromDirectories([]PackageDir{{Dir: root, ImportPath: tc.importPath}}, nil)
			if err != nil {
				t.Fatalf("BuildFromDirectories: %v", err)
			}
			for _, want := range []string{
				"net/mail.ParseAddress",
				"net/textproto.TrimString",
				"net/http.idnaASCII",
				"vendor/golang.org/x/net/idna.ToASCII",
			} {
				if graph.Functions[want] == nil {
					t.Errorf("function %q missing; have %v", want, functionKeys(graph))
				}
			}
			if callers := graph.Callers["net/textproto.TrimString"]; !slices.Contains(callers, "net/mail.ParseAddress") {
				t.Errorf("net/mail.ParseAddress -> net/textproto.TrimString missing: callers %v", callers)
			}
			if callers := graph.Callers["vendor/golang.org/x/net/idna.ToASCII"]; !slices.Contains(callers, "net/http.idnaASCII") {
				t.Errorf("net/http.idnaASCII -> vendored idna.ToASCII missing: callers %v", callers)
			}
		})
	}
}

// Outside the standard library a golang.org/x import is the module itself,
// even when the tree happens to carry a vendor directory.
func TestGoStdVendoredImport_OnlyInsideStd(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "vendor", "golang.org", "x", "net", "idna"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "go.mod"), []byte("module example.com/app\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := goStdVendoredImport(root, "golang.org/x/net/idna"); got != "golang.org/x/net/idna" {
		t.Fatalf("goStdVendoredImport outside std = %q, want the import as written", got)
	}
}
