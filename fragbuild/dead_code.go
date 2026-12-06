// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"path/filepath"
	"strings"
)

// deadCodeUserPackages is the application's package set the dead-code
// judgement (callgraph.Tracer.DeadIfUncalled) reads: Input.UserPackages when
// given, else the package of every function under the project root. Nil when
// neither names one, and nothing is then judged dead.
func deadCodeUserPackages(ctx *Context) map[string]bool {
	if ctx.UserPackages != nil {
		return ctx.UserPackages
	}
	if ctx.deadCodeUsersDone {
		return ctx.deadCodeUsers
	}
	ctx.deadCodeUsersDone = true
	root := ctx.ProjectRoot
	if root == "" || root == "." || ctx.Graph == nil {
		return nil
	}
	users := map[string]bool{}
	for _, decl := range ctx.Graph.Functions {
		if decl == nil || decl.FilePath == "" {
			continue
		}
		path := decl.FilePath
		if !filepath.IsAbs(path) {
			path = filepath.Join(root, path)
		}
		if within(root, path) && !ctx.inDependency(path) {
			users[decl.ID.Package] = true
		}
	}
	if len(users) > 0 {
		ctx.deadCodeUsers = users
	}
	return ctx.deadCodeUsers
}

// within reports whether path lies in dir.
func within(dir, path string) bool {
	rel, err := filepath.Rel(dir, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

// inDependency reports whether path lies in a dependency's directory (one
// vendored under the project root is not the project's).
func (ctx *Context) inDependency(path string) bool {
	for _, dep := range ctx.Dependencies {
		if dep.Dir != "" && within(dep.Dir, path) {
			return true
		}
	}
	return false
}
