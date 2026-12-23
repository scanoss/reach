// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"path"
	"strconv"
	"strings"
)

// stitch_go_package_init.go runs a Go package's initializers when the
// application uses the package. Go runs every imported package's `init`
// functions and package variable initializers before main, and no call
// expression names them: a fragment holds them as `<init:file#n>` and
// `<varinit:file>` functions nothing calls, which a stitch rooted at the
// application never reached. cosmossdk.io/math's
// `func init() { LegacyMaxSortableDec = LegacyOneDec().Quo(...) }` runs
// LegacyDec.Quo in every program that formats a decimal; GO-2024-3279 read
// unreachable there.
//
// A package counts as used when an edge from another package, or another
// component, enters one of its functions: each such edge also leads to the
// package's initializers, in the same edge map (traversed, ambiguous or
// name_only) as the edge that entered it, so a guess never proves an init.
// A package the application imports only for its types or constants is not
// entered here, so its initializers stay unreached.
//
// Only a package the program links runs: one in the import closure of the
// root's packages (goLinkedPackages), so never a dependency's `package main`,
// which nothing can import. An edge can enter a package the program does not
// link: a name_only guess (`.Close()` on an unknown receiver) lands on every
// method of the name in the closure's components, runc's CLI package main
// included. Its initializers then held a urfave/cli Action body, and GO-2021-0070
// read unknown for a program that never imports runc's main package.

// goPackageInitIndex maps each package of the closure's Go components to its
// initializer functions.
type goPackageInitIndex map[goPackageID][]graphNode

type goPackageID struct {
	component ComponentKey
	pkg       string
}

func indexGoPackageInits(closure []ComponentKey, fragments map[ComponentKey]Fragment) goPackageInitIndex {
	out := make(goPackageInitIndex)
	for _, key := range closure {
		fragment := fragments[key]
		if fragmentEcosystem(fragment) != "go" {
			continue
		}
		for i := range fragment.Functions {
			sig := fragment.Functions[i].Signature
			if pkg, ok := goInitializerPackage(sig); ok {
				id := goPackageID{component: key, pkg: pkg}
				out[id] = append(out[id], graphNode{Component: key, Function: sig})
			}
		}
	}
	return out
}

// goInitializerPackage returns the package of a `<init:...>` or
// `<varinit:...>` function.
func goInitializerPackage(signature string) (string, bool) {
	for _, marker := range []string{".<init:", ".<varinit:"} {
		if i := strings.Index(signature, marker); i > 0 {
			return signature[:i], true
		}
	}
	return "", false
}

// goSignaturePackage is the import path of a Go function key:
// `pkg.Func`, `pkg.(T).M`, `pkg.(*T).M`, `pkg.<init:file#1>`. An import
// path's last element may hold dots (`gopkg.in/yaml.v3`), a function name
// none.
func goSignaturePackage(signature string) string {
	if i := strings.Index(signature, ".("); i > 0 {
		return signature[:i]
	}
	if i := strings.Index(signature, ".<"); i > 0 {
		return signature[:i]
	}
	slash := strings.LastIndex(signature, "/")
	if i := strings.LastIndex(signature, "."); i > slash {
		return signature[:i]
	}
	return signature
}

// addGoPackageInitEdges adds, for each edge of each map that enters a Go
// package from outside it, edges from the entered function to the package's
// initializers.
func addGoPackageInitEdges(inits goPackageInitIndex, edgeMaps ...map[graphNode][]adjacencyEdge) {
	if len(inits) == 0 {
		return
	}
	const multiplePackages = "\x00"
	for _, edges := range edgeMaps {
		var hubEntryPkg map[graphNode]string
		for caller, targets := range edges {
			if isGoStdlibCallbackHub(caller) {
				continue
			}
			fromPkg := goSignaturePackage(caller.Function)
			for _, e := range targets {
				if !isGoStdlibCallbackHub(e.target) {
					continue
				}
				if hubEntryPkg == nil {
					hubEntryPkg = make(map[graphNode]string)
				}
				prev, seen := hubEntryPkg[e.target]
				switch {
				case !seen:
					if caller.Component == e.target.Component {
						hubEntryPkg[e.target] = fromPkg
					} else {
						hubEntryPkg[e.target] = multiplePackages
					}
				case prev != multiplePackages && (caller.Component != e.target.Component || prev != fromPkg):
					hubEntryPkg[e.target] = multiplePackages
				}
			}
		}

		added := make(map[graphNode]bool)
		var additions []graphNode
		for caller, targets := range edges {
			if isGoStdlibCallbackHub(caller) {
				solePkg, entered := hubEntryPkg[caller]
				if !entered {
					continue
				}
				for _, e := range targets {
					if isGoStdlibCallbackHub(e.target) {
						continue
					}
					to := goPackageID{component: e.target.Component, pkg: goSignaturePackage(e.target.Function)}
					if e.target.Component == caller.Component && solePkg != multiplePackages && solePkg == to.pkg {
						continue
					}
					if added[e.target] || len(inits[to]) == 0 {
						continue
					}
					added[e.target] = true
					additions = append(additions, e.target)
				}
				continue
			}
			from := goPackageID{component: caller.Component, pkg: goSignaturePackage(caller.Function)}
			for _, e := range targets {
				if isGoStdlibCallbackHub(e.target) {
					continue
				}
				to := goPackageID{component: e.target.Component, pkg: goSignaturePackage(e.target.Function)}
				if to == from || added[e.target] || len(inits[to]) == 0 {
					continue
				}
				added[e.target] = true
				additions = append(additions, e.target)
			}
		}
		for _, entered := range additions {
			id := goPackageID{component: entered.Component, pkg: goSignaturePackage(entered.Function)}
			for _, init := range inits[id] {
				if init != entered {
					edges[entered] = append(edges[entered], adjacencyEdge{target: init, resolution: ResolutionExact})
				}
			}
		}
	}
}

// keepLinkedGoPackageInits drops the initializers of the packages outside
// the import closure of the root's packages, when every Go fragment of the
// closure records its imports; it keeps them all otherwise. A dependency's
// `package main` is never in the closure: nothing can import it. A function
// named main does not mark one: Go keys a package by its directory, and a
// library directory can hold a `//go:build ignore` generator in package main
// (gopacket/layers' gen2.go) beside the package everyone imports.
func keepLinkedGoPackageInits(inits goPackageInitIndex, root ComponentKey, closure []ComponentKey, fragments map[ComponentKey]Fragment) {
	if len(inits) == 0 {
		return
	}
	linked := goLinkedPackages(root, closure, fragments)
	if linked == nil {
		return
	}
	for id := range inits {
		if id.component != root && !linked[id.pkg] {
			delete(inits, id)
		}
	}
}

// goLinkedPackages is the import closure of the root's Go packages over the
// imports of the closure's Go fragments, or nil when a Go fragment of the
// closure recorded none (the closure is then unknown).
func goLinkedPackages(root ComponentKey, closure []ComponentKey, fragments map[ComponentKey]Fragment) map[string]bool {
	rootFragment := fragments[root]
	if fragmentEcosystem(rootFragment) != "go" || rootFragment.GoImports == nil {
		return nil
	}
	imports := make(map[string][]string)
	for _, key := range closure {
		fragment := fragments[key]
		if fragmentEcosystem(fragment) != "go" {
			continue
		}
		if fragment.GoImports == nil {
			return nil
		}
		for pkg, paths := range fragment.GoImports {
			imports[pkg] = append(imports[pkg], paths...)
		}
	}
	linked := make(map[string]bool)
	var queue []string
	visit := func(pkg string) {
		if !linked[pkg] {
			linked[pkg] = true
			queue = append(queue, pkg)
		}
	}
	for pkg := range rootFragment.GoImports {
		visit(pkg)
	}
	for i := range rootFragment.Functions {
		sig := rootFragment.Functions[i].Signature
		if isSyntheticDispatchHubSignature(sig) {
			continue
		}
		visit(goSignaturePackage(sig))
	}
	for len(queue) > 0 {
		pkg := queue[0]
		queue = queue[1:]
		for _, imported := range imports[pkg] {
			visit(imported)
		}
	}
	return linked
}

// goImportsRecorded reports whether a Go fragment's producer recorded its
// files' imports (graph-fragment-1.32+), so that no imports means none.
func goImportsRecorded(e *GraphFragmentExport) bool {
	if e.Imports != nil {
		return true
	}
	minor, ok := strings.CutPrefix(e.SchemaVersion, "graph-fragment-1.")
	if !ok {
		return false
	}
	n, err := strconv.Atoi(minor)
	return err == nil && n >= 32
}

// goPackageImports groups a Go fragment's imports, keyed by file, by the
// package of each file: the package of the functions the file declares, or
// of another file of its directory, or the module path joined with the
// directory for a directory that declares no function.
func goPackageImports(module string, functions []Function, imports map[string][]GraphFragmentImport) map[string][]string {
	fileOf := make(map[string]string)
	dirOf := make(map[string]string)
	for i := range functions {
		f := &functions[i]
		if f.FilePath == "" {
			continue
		}
		pkg := goSignaturePackage(f.Signature)
		if _, ok := fileOf[f.FilePath]; !ok {
			fileOf[f.FilePath] = pkg
		}
		if dir := path.Dir(f.FilePath); dirOf[dir] == "" {
			dirOf[dir] = pkg
		}
	}
	out := make(map[string][]string)
	for file, specs := range imports {
		pkg := fileOf[file]
		if pkg == "" {
			pkg = dirOf[path.Dir(file)]
		}
		if pkg == "" {
			pkg = module
			if dir := path.Dir(file); dir != "." {
				pkg = module + "/" + dir
			}
		}
		for _, spec := range specs {
			if spec.Module != "" {
				out[pkg] = append(out[pkg], spec.Module)
			}
		}
		if _, ok := out[pkg]; !ok {
			out[pkg] = nil
		}
	}
	return out
}
