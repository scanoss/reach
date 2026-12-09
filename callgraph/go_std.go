// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"golang.org/x/mod/modfile"
)

// goStdModule is the module path GOROOT/src declares (`module std`). The
// standard library's packages are not named under it: crypto/tls is
// "crypto/tls", not "std/crypto/tls". A tree declaring it is the standard
// library of one Go release, which is how pkg:golang/stdlib is mined.
const goStdModule = "std"

// goStdRoots caches, per directory, the root of the standard library tree the
// directory lies in, or "" when it lies in none.
var goStdRoots sync.Map

// goStdRootOf returns the directory declaring `module std` that governs dir:
// the nearest ancestor (dir included) with a go.mod, when that go.mod declares
// the standard library. Otherwise "".
func goStdRootOf(dir string) string {
	dir = filepath.Clean(dir)
	if root, ok := goStdRoots.Load(dir); ok {
		return root.(string)
	}
	root := ""
	if data, err := os.ReadFile(filepath.Join(dir, "go.mod")); err == nil {
		if modfile.ModulePath(data) == goStdModule {
			root = dir
		}
	} else if parent := filepath.Dir(dir); parent != dir {
		root = goStdRootOf(parent)
	}
	goStdRoots.Store(dir, root)
	return root
}

// goStdVendoredImport is the package an import of a standard library file
// names. The standard library vendors golang.org/x code under
// GOROOT/src/vendor and the go command resolves `import "golang.org/x/net/..."`
// there, so the package is "vendor/golang.org/x/net/...", the path the go
// command and the vulnerability database give it. Every other import, and
// every import outside the standard library, is returned as written.
func goStdVendoredImport(fileDir, path string) string {
	first, _, _ := strings.Cut(path, "/")
	if !strings.Contains(first, ".") {
		return path
	}
	root := goStdRootOf(fileDir)
	if root == "" {
		return path
	}
	if info, err := os.Stat(filepath.Join(root, "vendor", filepath.FromSlash(path))); err == nil && info.IsDir() {
		return "vendor/" + path
	}
	return path
}
