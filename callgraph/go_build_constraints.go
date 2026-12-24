// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"bufio"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go/build/constraint"

	"golang.org/x/mod/modfile"
)

// A Go file's build constraint names release tags (go1.N), GOOS and GOARCH
// values and custom tags. Of those the scan knows only the release floor: a
// module whose go.mod says `go 1.23` is built by Go 1.23 or later, so go1.N
// holds for every N up to 23. A file whose constraint is false whatever the
// other tags are (`//go:build !go1.20` in that module) is never compiled and
// is not parsed. Every other file is kept, and same-name declarations of the
// files kept are variants of one another (rekeyRedefinition).

// goModuleMinor returns N of the `go 1.N` directive of the go.mod governing
// dir, the nearest one at or above it, or -1 when there is none.
func goModuleMinor(dir string) int {
	for dir = filepath.Clean(dir); ; {
		data, err := os.ReadFile(filepath.Join(dir, "go.mod"))
		if err == nil {
			return goDirectiveMinor(dir, data)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			return -1
		}
		dir = parent
	}
}

func goDirectiveMinor(dir string, data []byte) int {
	file, err := modfile.ParseLax(filepath.Join(dir, "go.mod"), data, nil)
	if err != nil || file.Go == nil {
		return -1
	}
	major, rest, _ := strings.Cut(file.Go.Version, ".")
	minor, _, _ := strings.Cut(rest, ".")
	n, err := strconv.Atoi(minor)
	if major != "1" || err != nil {
		return -1
	}
	return n
}

// goFileNeverBuilt reports whether the build constraint of the file at path
// is false for every build of a module whose go directive is go 1.minor.
func goFileNeverBuilt(path string, minor int) bool {
	if minor < 0 {
		return false
	}
	expr := goFileConstraint(path)
	if expr == nil {
		return false
	}
	value, known := goConstraintValue(expr, goReleaseTag(minor))
	return known && !value
}

// goFileIgnored reports a file no build compiles because its constraint asks
// for the ignore tag: a generator or an example run by hand.
func goFileIgnored(path string) bool {
	expr := goFileConstraint(path)
	if expr == nil {
		return false
	}
	value, known := goConstraintValue(expr, func(tag string) (bool, bool) { return false, tag == "ignore" })
	return known && !value
}

// goFileConstraint reads the constraint of the comment lines above the
// package clause: the //go:build line, or the conjunction of the legacy
// // +build lines when there is none.
func goFileConstraint(path string) constraint.Expr {
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	var plus constraint.Expr
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if !strings.HasPrefix(line, "//") {
			break
		}
		if constraint.IsGoBuild(line) {
			expr, err := constraint.Parse(line)
			if err != nil {
				return nil
			}
			return expr
		}
		if constraint.IsPlusBuild(line) {
			expr, err := constraint.Parse(line)
			if err != nil {
				return nil
			}
			if plus == nil {
				plus = expr
			} else {
				plus = &constraint.AndExpr{X: plus, Y: expr}
			}
		}
	}
	return plus
}

// goConstraintValue evaluates expr with the tags tag knows: known is false
// when the value depends on another one.
func goConstraintValue(expr constraint.Expr, tag func(string) (value, known bool)) (value, known bool) {
	switch e := expr.(type) {
	case *constraint.TagExpr:
		return tag(e.Tag)
	case *constraint.NotExpr:
		value, known := goConstraintValue(e.X, tag)
		return !value, known
	case *constraint.AndExpr:
		x, xKnown := goConstraintValue(e.X, tag)
		y, yKnown := goConstraintValue(e.Y, tag)
		if xKnown && !x || yKnown && !y {
			return false, true
		}
		return true, xKnown && yKnown
	case *constraint.OrExpr:
		x, xKnown := goConstraintValue(e.X, tag)
		y, yKnown := goConstraintValue(e.Y, tag)
		if xKnown && x || yKnown && y {
			return true, true
		}
		return false, xKnown && yKnown
	}
	return false, false
}

// goReleaseTag evaluates a release tag for a module at go 1.minor.
func goReleaseTag(minor int) func(tag string) (value, known bool) {
	return func(tag string) (value, known bool) {
		release, ok := strings.CutPrefix(tag, "go1.")
		if !ok {
			return false, false
		}
		n, err := strconv.Atoi(release)
		if err != nil || n > minor {
			return false, false
		}
		return true, true
	}
}
