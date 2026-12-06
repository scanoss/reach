// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package skip

import (
	"os"
	"slices"
	"strings"
)

// proseDirs are the DefaultSkippedDirs that hold documentation.
var proseDirs = []string{"docs", "doc"}

// routeTreeDirs are the directories a JavaScript framework maps to URLs:
// Next.js app/ and pages/, Remix app/routes/, SvelteKit src/routes/, Nuxt
// pages/. A directory inside one is a route, so app/docs/page.tsx is the
// /docs page, not documentation.
var routeTreeDirs = []string{"app", "pages", "routes"}

// routeTreeProse reports whether every documentation segment of rel sits
// inside a route tree of a Node package: below an app, pages or routes
// directory whose parent (or the src directory it sits in) holds a
// package.json. Skipping such a directory
// drops the pages a site serves, and with them every call they make.
//
// path is rel joined to the walked root; the package.json check reads the
// directories along it.
func routeTreeProse(path, rel string) bool {
	root, ok := strings.CutSuffix(path, rel)
	if !ok {
		return false
	}
	segments := strings.Split(rel, "/")
	route, found := -1, false
	for i, segment := range segments {
		if !slices.Contains(proseDirs, segment) {
			if route < 0 && slices.Contains(routeTreeDirs, segment) && routeTreeAt(root, segments[:i]) {
				route = i
			}
			continue
		}
		if route < 0 {
			return false
		}
		found = true
	}
	return found
}

// routeTreeAt reports whether a route directory under the directory parent
// names belongs to a Node package: parent holds a package.json, or parent is
// the package's src directory.
func routeTreeAt(root string, parent []string) bool {
	if isNodePackage(root + strings.Join(parent, "/")) {
		return true
	}
	n := len(parent)
	return n > 0 && parent[n-1] == "src" && isNodePackage(root+strings.Join(parent[:n-1], "/"))
}

// isNodePackage reports whether dir holds a package.json.
func isNodePackage(dir string) bool {
	if dir == "" {
		dir = "."
	}
	info, err := os.Stat(strings.TrimSuffix(dir, "/") + "/package.json")
	return err == nil && !info.IsDir()
}
