// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

func buildGoCallbackGraph(t *testing.T, source string) *CallGraph {
	t.Helper()
	root := writePythonTree(t, map[string]string{"main.go": source})
	graph, err := NewBuilderForEcosystem("go", NewGoParser()).BuildFromDirectories([]PackageDir{{Dir: root, ImportPath: "app"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	return graph
}

func TestBuilder_GoCallbackReferences(t *testing.T) {
	t.Parallel()
	const header = `package main

import (
	"context"
	"io/fs"
	"path/filepath"
	"slices"
	"sort"
	"sync"
	"time"

	"golang.org/x/sync/errgroup"
)

var once sync.Once

func cmp(a, b int) int { return 0 }
func tick()           {}
func job()            {}
func task() error     { return nil }
func walk(p string, d fs.DirEntry, err error) error { return nil }
func less(i, j int) bool { return false }

`
	tests := []callbackCase{
		{
			name: "standard library callbacks",
			source: `func start(xs []int) {
	slices.SortFunc(xs, cmp)
	sort.Slice(xs, less)
	time.AfterFunc(time.Second, tick)
	filepath.WalkDir(".", walk)
}
`,
			want: []string{"app.start -> app.cmp", "app.start -> app.less", "app.start -> app.tick", "app.start -> app.walk"},
		},
		{
			name: "package variable Once and errgroup values",
			source: `func start(ctx context.Context) {
	once.Do(job)
	var g errgroup.Group
	g.Go(task)
}
`,
			want: []string{"app.start -> app.job", "app.start -> app.task"},
		},
		{
			name: "errgroup from WithContext",
			source: `func start(ctx context.Context) {
	g, _ := errgroup.WithContext(ctx)
	g.Go(task)
}
`,
			want: []string{"app.start -> app.task"},
		},
		{
			name: "range variable, type switch binding, named result and literal parameter shadow the function",
			source: `func viaRange(g *errgroup.Group, checks []func() error) {
	for _, task := range checks {
		g.Go(task)
	}
}

func viaTypeSwitch(g *errgroup.Group, v any) {
	switch job := v.(type) {
	case func() error:
		g.Go(job)
	}
}

func viaResult(g *errgroup.Group) (task func() error) {
	g.Go(task)
	return
}

func viaLiteral(g *errgroup.Group) {
	func(job func() error) { g.Go(job) }(nil)
}
`,
			not: []string{"app.viaRange -> app.task", "app.viaTypeSwitch -> app.job", "app.viaResult -> app.task", "app.viaLiteral -> app.job"},
		},
		{
			name: "go statement and callback in one function",
			source: `func start(g *errgroup.Group) {
	go tick()
	g.Go(task)
}
`,
			want: []string{"app.start -> app.task", "app.start -> app.tick"},
		},
		{
			name: "any registrar: the callee holds the value to call it",
			source: `func reg(f func()) { f() }

func start() {
	reg(job)
}
`,
			want: []string{"app.start -> app.job"},
		},
		{
			name: "function literal and call result arguments",
			source: `func make1() func() { return job }

func start() {
	once.Do(make1())
	once.Do(func() {})
}
`,
			not: []string{"app.start -> app.job"},
		},
		{
			name: "local variable shadows the function",
			source: `func start(xs []int) {
	job := func() {}
	once.Do(job)
}
`,
			not: []string{"app.start -> app.job"},
		},
		{
			name: "parameter shadows the function",
			source: `func start(job func()) {
	once.Do(job)
}
`,
			not: []string{"app.start -> app.job"},
		},
		{
			name: "name that resolves to nothing",
			source: `func start() {
	once.Do(ghost)
	once.Do(other.Thing)
}
`,
			not: []string{"app.start -> app.ghost"},
		},
		{
			name: "argument position that takes no callback",
			source: `func start(xs []int) {
	sort.Slice(job, nil)
	time.AfterFunc(0, nil)
}
`,
			not: []string{"app.start -> app.job"},
		},
		{
			name: "method value on a value of a declared type",
			source: `type T struct{}

func (T) m() {}

type P struct{}

func (*P) n() {}

func start(t T) {
	once.Do(t.m)
	p := &P{}
	reg(p.n)
}

func reg(f func()) { f() }
`,
			want: []string{"app.start -> app.(T).m", "app.start -> app.(*P).n"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			graph := buildGoCallbackGraph(t, header+tc.source)
			checkCallbackEdges(t, graph, tc)
		})
	}
}

// A handler field assigned after the literal is built is an entry point, as
// it is in &cobra.Command{RunE: run}.
func TestBuilder_GoAssignedHandlerFieldIsAnEntryPoint(t *testing.T) {
	t.Parallel()
	graph := buildGoCallbackGraph(t, `package main

import "github.com/spf13/cobra"

type own struct{ RunE func() }

type holder struct{ cmd *cobra.Command }

func run1()      {}
func run2()      {}
func run3()      {}
func run4()      {}
func complete()  {}
func notAHandler() {}
func ownRun()    {}
func untouched() {}

func build(c *cobra.Command, h *holder) {
	cmd := &cobra.Command{}
	cmd.RunE = run1
	c.PreRunE = run2
	h.cmd.PostRun = run3
	cmd.Use, cmd.ValidArgsFunction = "x", complete
	cmd.Annotations = notAHandler
	o := &own{}
	o.RunE = ownRun
	cmd.RunE = func() {}
}
`)
	for _, name := range []string{"run1", "run2", "run3", "complete"} {
		if got := graph.Functions["app."+name].EntryKind; got == "" {
			t.Errorf("%s is not an entry point, want the cobra handler it is assigned to", name)
		}
	}
	for _, name := range []string{"run4", "notAHandler", "ownRun", "untouched"} {
		if got := graph.Functions["app."+name].EntryKind; got != "" {
			t.Errorf("%s is an entry point (%q), want none", name, got)
		}
	}
}

// A handler passed to a catalog registration call (http.HandleFunc, also
// through http.HandlerFunc(h) or as a method value) is an entry point the
// framework calls, not a value the registrar calls: no reference edge from
// the registrar, so its chains start at the handler. A function value passed
// to any other call still gets its edge.
func TestBuilder_GoRegisteredHandlerIsNoValueReference(t *testing.T) {
	t.Parallel()
	graph := buildGoCallbackGraph(t, `package main

import "net/http"

type api struct{}

func (a *api) sign(w http.ResponseWriter, r *http.Request) {}

func digest(w http.ResponseWriter, r *http.Request) {}
func legacy(w http.ResponseWriter, r *http.Request) {}
func job()                                          {}
func reg(f func())                                  { f() }

func main() {
	a := &api{}
	http.HandleFunc("/digest", digest)
	http.Handle("/legacy", http.HandlerFunc(legacy))
	http.HandleFunc("/sign", a.sign)
	reg(job)
	http.ListenAndServe(":8080", nil)
}
`)
	checkCallbackEdges(t, graph, callbackCase{
		want: []string{"app.main -> app.job"},
		not:  []string{"app.main -> app.digest", "app.main -> app.legacy", "app.main -> app.(*api).sign"},
	})
	for _, id := range []string{"app.digest", "app.legacy", "app.(*api).sign"} {
		if fn := graph.Functions[id]; fn == nil || fn.EntryKind == "" {
			t.Errorf("%s is no entry point", id)
		}
	}
}

// A function value converted to a named function type with methods is no
// call of the converting function: the type's method calls it when a dynamic
// call dispatches to the value (gopacket's DecodeFunc, GO-2026-6122). A
// conversion to a type without methods, or to a type of another module, and
// a value passed to a function keep the edge from the passing function.
func TestBuilder_GoConvertedFunctionValueIsLinkedFromTheTypesMethods(t *testing.T) {
	t.Parallel()
	graph := buildGoCallbackGraph(t, `package main

import "net/http"

type DecodeFunc func([]byte) error

func (d DecodeFunc) Decode(data []byte) error { return d(data) }

type plain func()

type metadata struct{ decoder DecodeFunc }

var table [4]metadata

func decodeARP(data []byte) error { return nil }
func decodeIP(data []byte) error  { return nil }
func hook()                       {}
func serve(w http.ResponseWriter, r *http.Request) {}
func reg(f func())                { f() }
func job()                        {}

func initTable() {
	table[0] = metadata{decoder: DecodeFunc(decodeARP)}
	table[1].decoder = DecodeFunc(decodeIP)
	_ = plain(hook)
	_ = http.HandlerFunc(serve)
	reg(job)
}
`)
	checkCallbackEdges(t, graph, callbackCase{
		want: []string{
			"app.(DecodeFunc).Decode -> app.decodeARP", "app.(DecodeFunc).Decode -> app.decodeIP",
			"app.initTable -> app.hook", "app.initTable -> app.serve", "app.initTable -> app.job",
		},
		not: []string{"app.initTable -> app.decodeARP", "app.initTable -> app.decodeIP"},
	})
}
