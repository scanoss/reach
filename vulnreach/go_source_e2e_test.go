// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The Go source end-to-end tests build a library and an application from real
// Go source the way the client's reach command does (the library as its own
// project, the application typed by the library's source), stitch them and
// read the verdict of one card on one library method. They pin verdicts that
// the executable oracle (scanoss/vuln_rules, docs/ORACLE.md) found wrong: a
// test that ran the target while reach said unreachable.

const (
	goLibModule  = "example.com/lib"
	goLibVersion = "v1.0.0"
	goAppModule  = "example.com/app"
)

var goLibKey = ComponentKey{Purl: "pkg:golang/" + goLibModule, Version: goLibVersion}

func writeGoTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func buildGoGraph(t *testing.T, dir, module string, roots []callgraph.GoSourceRoot) *callgraph.CallGraph {
	t.Helper()
	parser := callgraph.NewParserForEcosystem(fragbuild.EcosystemGo)
	builder := callgraph.NewBuilderForEcosystem(fragbuild.EcosystemGo, parser)
	builder.SetTypeResolver(callgraph.NewGoSourceTypeResolver(roots))
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

// goSourceVerdict builds lib (module example.com/lib) and app (example.com/app,
// importing it) and returns the verdict of a card whose only target is target.
func goSourceVerdict(t *testing.T, lib, app map[string]string, target string) AdvisoryVerdict {
	t.Helper()
	root := t.TempDir()
	libDir := filepath.Join(root, "lib")
	appDir := filepath.Join(root, "app")
	lib["go.mod"] = "module " + goLibModule + "\n\ngo 1.22\n"
	app["go.mod"] = "module " + goAppModule + "\n\ngo 1.22\n\nrequire " + goLibModule + " " + goLibVersion + "\n"
	writeGoTree(t, libDir, lib)
	writeGoTree(t, appDir, app)

	libExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildGoGraph(t, libDir, goLibModule, nil),
		Ecosystem: fragbuild.EcosystemGo, RootModule: goLibModule, ProjectRoot: libDir,
	})
	appExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildGoGraph(t, appDir, goAppModule, []callgraph.GoSourceRoot{{Dir: libDir, Module: goLibModule}}),
		Ecosystem: fragbuild.EcosystemGo, RootModule: goAppModule, ProjectRoot: appDir,
	})
	card := &Card{
		RuleID: RuleIDPrefix + "GO-TEST-1", Advisory: "GO-TEST-1", PURL: goLibKey.Purl,
		Affected: affected.Affected{Ranges: []affected.Range{{Type: affected.TypeSemver, Events: []affected.Event{{Introduced: "0"}, {Fixed: "1.1.0"}}}}},
		Targets:  []Target{{Function: target, Role: RoleRootCause}},
	}
	return only(t, mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{{Purl: goLibKey.Purl, Version: goLibKey.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{goLibKey: libExport.ToFragment(goLibKey)},
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: []*Card{card}},
	}))
}

// reachedOrUndecided fails a verdict that tells the user the target is not
// called: the application calls it.
func reachedOrUndecided(t *testing.T, v AdvisoryVerdict) {
	t.Helper()
	switch v.Verdict {
	case Reachable, Conditional, Unknown:
	default:
		t.Fatalf("verdict %s (%s), want reachable, conditional or unknown: the application calls the target; %+v", v.Verdict, v.Reason, v)
	}
}

const goPointPkg = `package lib

type Point struct{ x int }

func NewPoint() *Point { return &Point{x: 1} }

// MultiScalarMult has a pointer receiver.
func (v *Point) MultiScalarMult(s []int, p []*Point) *Point {
	for i := range s {
		v.x += s[i] * p[i].x
	}
	return v
}

// Bytes has a value receiver.
func (v Point) Bytes() []byte { return []byte{byte(v.x)} }
`

// A pointer-receiver method called on an addressable value (`var p T; p.M()`,
// `c := T{}; c.M()`) is the call Go writes as (&p).M(): the method of *T runs.
// The oracle found it unreachable in edwards25519 GO-2026-4503 (`var p Point;
// p.MultiScalarMult`) and helm GHSA-jm56-5h66-w453 (`c := ChartDownloader{…};
// c.ResolveChartVersion`), while `new(T)` and `&T{}` were conditional.
func TestGoSourcePointerReceiverOnAddressableValue(t *testing.T) {
	const target = goLibModule + ".(*Point).MultiScalarMult"
	cases := map[string]string{
		"var declaration": `package main

import "example.com/lib"

func main() {
	var p lib.Point
	p.MultiScalarMult([]int{1}, []*lib.Point{lib.NewPoint()})
}
`,
		"composite literal": `package main

import "example.com/lib"

func main() {
	c := lib.Point{}
	c.MultiScalarMult([]int{1}, []*lib.Point{lib.NewPoint()})
}
`,
		"pointer, the control": `package main

import "example.com/lib"

func main() {
	p := new(lib.Point)
	p.MultiScalarMult([]int{1}, []*lib.Point{lib.NewPoint()})
}
`,
	}
	for name, app := range cases {
		t.Run(name, func(t *testing.T) {
			reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"point.go": goPointPkg}, map[string]string{"main.go": app}, target))
		})
	}

	// The reverse spelling: a value-receiver method called through a pointer.
	t.Run("value receiver through a pointer", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	p := lib.NewPoint()
	_ = p.Bytes()
	q := &lib.Point{}
	_ = q.Bytes()
}
`
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"point.go": goPointPkg}, map[string]string{"main.go": app}, goLibModule+".(Point).Bytes"))
	})

	// Not called at all: still unreachable, so the fix does not just widen.
	t.Run("not called", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	var p lib.Point
	_ = p.Bytes()
}
`
		v := goSourceVerdict(t, map[string]string{"point.go": goPointPkg}, map[string]string{"main.go": app}, target)
		if v.Verdict != Unreachable {
			t.Fatalf("verdict %s (%s), want unreachable: nothing calls MultiScalarMult", v.Verdict, v.Reason)
		}
	})
}
