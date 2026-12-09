// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "strings"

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
	for _, edges := range edgeMaps {
		added := make(map[graphNode]bool)
		var additions []graphNode
		for caller, targets := range edges {
			from := goPackageID{component: caller.Component, pkg: goSignaturePackage(caller.Function)}
			for _, e := range targets {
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
