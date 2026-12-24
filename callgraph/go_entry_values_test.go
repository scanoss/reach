// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"testing"
)

func buildScopeGraph(t *testing.T, ecosystem string, parser Parser, files map[string]string) *CallGraph {
	t.Helper()
	root := writePythonTree(t, files)
	graph, err := NewBuilderForEcosystem(ecosystem, parser).BuildFromDirectories([]PackageDir{{Dir: root, ImportPath: "app"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	return graph
}

// A function stored or handed back as a value is as reachable as the code
// that does it, like one passed as an argument.
func TestBuilder_GoHeldValueReferences(t *testing.T) {
	t.Parallel()
	graph := buildGoCallbackGraph(t, `package main

type op struct{ run func() }

func inMap()     {}
func inSlice()   {}
func inStruct()  {}
func elided()    {}
func assigned()  {}
func short()     {}
func declared()  {}
func returned()  {}
func sent()      {}
func shadowed()  {}

func hold(o *op, c chan func(), shadowed func()) func() {
	_ = map[string]func(){"a": inMap}
	_ = []func(){inSlice}
	_ = op{run: inStruct}
	_ = []op{{run: elided}}
	o.run = assigned
	f := short
	var g func() = declared
	c <- sent
	o.run = shadowed
	f()
	g()
	return returned
}
`)
	for _, name := range []string{"inMap", "inSlice", "inStruct", "elided", "assigned", "short", "declared", "returned", "sent"} {
		if !slices.Contains(graph.Callers["app."+name], "app.hold") {
			t.Errorf("%s has callers %v, want hold", name, graph.Callers["app."+name])
		}
	}
	if callers := graph.Callers["app.shadowed"]; len(callers) != 0 {
		t.Errorf("shadowed has callers %v, want none: a parameter shadows it", callers)
	}
}

// The handlers of a catalog struct are entry points when the literal leaves
// its type out, and when the field is set on what a constructor returns.
func TestBuilder_GoHandlerFieldForms(t *testing.T) {
	t.Parallel()
	graph := buildGoCallbackGraph(t, `package main

import (
	"github.com/labstack/echo/v4"
	"github.com/urfave/cli/v2"
)

func sign()   {}
func fail()   {}
func other()  {}

func build() {
	_ = []*cli.Command{{Name: "sign", Action: sign, Usage: other}}
	e := echo.New()
	e.HTTPErrorHandler = fail
}
`)
	for _, name := range []string{"sign", "fail"} {
		if got := graph.Functions["app."+name]; got.EntryKind != RootKindFrameworkEntry || len(graph.Callers["app."+name]) != 0 {
			t.Errorf("%s = %q with callers %v, want a framework entry nothing calls", name, got.EntryKind, graph.Callers["app."+name])
		}
	}
	if got := graph.Functions["app.other"].EntryKind; got != "" {
		t.Errorf("other is an entry point (%q), want none", got)
	}
}

// Only the main of package main, in a file a build compiles, starts a
// program: a generator run by hand does not turn its library into dead code.
func TestGoMainThatStartsNoProgram(t *testing.T) {
	t.Parallel()
	const lib = "package lib\n\nfunc sink() {}\n\nfunc Sign() { sink() }\n"
	for name, gen := range map[string]string{
		"ignored file":  "//go:build ignore\n\npackage main\n\nfunc main() {}\n",
		"other package": "package lib\n\nfunc main() {}\n",
	} {
		trace := scopeCase{ecosystem: ecosystemGo, parser: goParser, target: "sink", files: map[string]string{
			"go.mod": "module app\n\ngo 1.22\n", "lib.go": lib, "gen.go": gen,
		}}.trace(t)
		t.Log(name)
		wantNoCallersRoot(t, trace, "Sign")
	}
	// A constraint on a platform is not the ignore tag.
	wantUnreachable(t, scopeCase{ecosystem: ecosystemGo, parser: goParser, target: "sink", files: map[string]string{
		"go.mod":  "module app\n\ngo 1.22\n",
		"keys.go": "package main\n\nfunc sink() {}\n\nfunc sign() { sink() }\n",
		"main.go": "//go:build !linux\n\npackage main\n\nfunc main() {}\n",
	}}.trace(t))
}

// A function exported to C is an entry point of the shared library.
func TestGoCgoExportIsAnEntryPoint(t *testing.T) {
	t.Parallel()
	graph := buildGoCallbackGraph(t, `package main

import "C"

//export Sign
func Sign() {}

// Sign another way.
//
//export SignAll
func SignAll() {}

func plain() {}

func main() {}
`)
	for name, want := range map[string]RootKind{"Sign": RootKindFrameworkEntry, "SignAll": RootKindFrameworkEntry, "plain": ""} {
		if got := graph.Functions["app."+name].EntryKind; got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

// A gRPC service type's own methods are entry points, its helpers are not,
// when the generated interface is in the graph.
func TestGoEmbeddedServerMarksTheServiceMethods(t *testing.T) {
	t.Parallel()
	root := writePythonTree(t, map[string]string{
		"go.mod":   "module app\n\ngo 1.22\n",
		"pb/pb.go": "package pb\n\nimport \"context\"\n\ntype KeysServer interface {\n\tSign(context.Context, *Req) (*Res, error)\n}\n\ntype Req struct{}\ntype Res struct{}\ntype UnimplementedKeysServer struct{}\n",
		"main.go":  "package main\n\nimport (\n\t\"context\"\n\n\t\"app/pb\"\n)\n\ntype server struct{ pb.UnimplementedKeysServer }\n\nfunc (s *server) Sign(ctx context.Context, r *pb.Req) (*pb.Res, error) { return nil, nil }\nfunc (s *server) Close() {}\n\nfunc main() {}\n",
	})
	graph, err := NewBuilderForEcosystem(ecosystemGo, NewGoParser()).BuildFromDirectories([]PackageDir{{Dir: root, ImportPath: "app"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := graph.Functions["app.(*server).Sign"].EntryKind; got != RootKindFrameworkEntry {
		t.Errorf("Sign = %q, want a framework entry", got)
	}
	if got := graph.Functions["app.(*server).Close"].EntryKind; got != "" {
		t.Errorf("Close = %q, want none: the service has no such method", got)
	}
}
