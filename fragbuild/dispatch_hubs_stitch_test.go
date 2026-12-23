// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"
)

func writeTempFiles(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, content := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func stitchDepFinding(t *testing.T, root, dep graphfrag.ComponentKey, rootFrag, depFrag graphfrag.Fragment, eco string) graphfrag.ExportFindingGraph {
	t.Helper()
	deps := graphfrag.DependencyGraph{root: {dep}}
	frags := map[graphfrag.ComponentKey]graphfrag.Fragment{root: rootFrag, dep: depFrag}
	res, err := graphfrag.StitchWithOptions(root, deps, frags, graphfrag.StitchOptions{
		EntryRootedOnly:          true,
		AmbiguousDispatchUnknown: true,
	})
	if err != nil {
		t.Fatalf("StitchWithOptions: %v", err)
	}
	cg := res.ToCallgraphExport(root, graphfrag.ScanMeta{Ecosystem: eco})
	if len(cg.FindingGraphs) != 1 {
		t.Fatalf("finding graphs = %d, want 1: %+v", len(cg.FindingGraphs), cg.FindingGraphs)
	}
	return cg.FindingGraphs[0]
}

func TestDispatchHubs_EndToEndStitchGoUnresolvedDispatch(t *testing.T) {
	const numCallers = 25
	const numImpls = 25

	depDir := t.TempDir()
	files := map[string]string{
		"iface/iface.go": "package iface\n\ntype Closer interface { Close() error }\n",
	}
	var libSrc strings.Builder
	libSrc.WriteString("package lib\n\nimport \"example.com/lib/iface\"\n\n")
	for i := range numCallers {
		fmt.Fprintf(&libSrc, "func Caller%02d(c iface.Closer) error { return c.Close() }\n", i)
	}
	files["lib/lib.go"] = libSrc.String()
	for i := range numImpls {
		pkg := fmt.Sprintf("p%02d", i)
		files[pkg+"/"+pkg+".go"] = fmt.Sprintf(
			"package %s\n\ntype Impl struct{}\n\nfunc (t *Impl) Close() error { return nil }\n",
			pkg,
		)
	}
	writeTempFiles(t, depDir, files)

	builder := callgraph.NewBuilderForEcosystem("go", callgraph.NewGoParser())
	g, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: depDir, ImportPath: "example.com/lib"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	export := Build(Input{
		Graph:       g,
		Ecosystem:   EcosystemGo,
		RootModule:  "example.com/lib",
		ProjectRoot: depDir,
	})
	if len(export.InternalEdges) >= numCallers*numImpls/2 {
		t.Fatalf("exported InternalEdges = %d, want O(callers+impls) << %d", len(export.InternalEdges), numCallers*numImpls)
	}

	root := graphfrag.ComponentKey{Purl: "pkg:golang/example.com/app", Version: "1.0.0"}
	dep := graphfrag.ComponentKey{Purl: "pkg:golang/example.com/lib", Version: "1.0.0"}
	rootFrag := graphfrag.Fragment{
		Component: root,
		Module:    "example.com/app",
		Functions: []graphfrag.Function{{Signature: "example.com/app.Main", FunctionName: "example.com/app.Main"}},
		ExternalCalls: []graphfrag.ExternalCall{{
			Caller:          "example.com/app.Main",
			TargetSignature: "example.com/lib/lib.Caller00",
			Resolution:      graphfrag.ResolutionExact,
			MethodName:      "Caller00",
			CallSite:        5,
		}},
	}
	depFrag := export.ToFragment(dep)
	depFrag.CryptoOperations = []graphfrag.CryptoOperation{{
		Function:  "example.com/lib/p00.(*Impl).Close",
		FindingID: "f-1",
		RuleID:    "rule.test",
		FilePath:  "p00/p00.go",
		StartLine: 5,
	}}

	fg := stitchDepFinding(t, root, dep, rootFrag, depFrag, "go")
	if fg.Reachability != graphfrag.ReachabilityUnknown || fg.UnresolvedReason != graphfrag.UnresolvedReasonDispatch {
		t.Fatalf("finding = (%s, %s), want (unknown, %s)", fg.Reachability, fg.UnresolvedReason, graphfrag.UnresolvedReasonDispatch)
	}
}

func TestDispatchHubs_EndToEndStitchJavaAmbiguousDispatch(t *testing.T) {
	const numCallers = 25
	const numImpls = 25

	depDir := t.TempDir()
	files := map[string]string{
		"com/acme/Worker.java": "package com.acme;\npublic interface Worker { void run(); }\n",
	}
	for i := range numImpls {
		name := fmt.Sprintf("Impl%02d", i)
		files["com/acme/"+name+".java"] = fmt.Sprintf(
			"package com.acme;\npublic class %s implements Worker { public void run() {} }\n",
			name,
		)
	}
	var lib strings.Builder
	lib.WriteString("package com.acme;\npublic class Lib {\n")
	for i := range numCallers {
		fmt.Fprintf(&lib, "  public void call%02d(Worker w) { w.run(); }\n", i)
	}
	lib.WriteString("}\n")
	files["com/acme/Lib.java"] = lib.String()
	writeTempFiles(t, depDir, files)

	builder := callgraph.NewBuilderForEcosystem("java", callgraph.NewJavaParser())
	g, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: depDir, ImportPath: "com.acme"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	export := Build(Input{
		Graph:       g,
		Ecosystem:   EcosystemJava,
		RootModule:  "com.acme",
		ProjectRoot: depDir,
	})
	if len(export.InternalEdges) >= numCallers*numImpls/2 {
		t.Fatalf("exported InternalEdges = %d, want O(callers+impls) << %d", len(export.InternalEdges), numCallers*numImpls)
	}

	root := graphfrag.ComponentKey{Purl: "pkg:maven/com.app/app", Version: "1.0.0"}
	dep := graphfrag.ComponentKey{Purl: "pkg:maven/com.acme/lib", Version: "1.0.0"}
	rootFrag := graphfrag.Fragment{
		Component: root,
		Module:    "com.app",
		Functions: []graphfrag.Function{{Signature: "com.app.(Main).main#1", FunctionName: "com.app.Main.main"}},
		ExternalCalls: []graphfrag.ExternalCall{{
			Caller:          "com.app.(Main).main#1",
			TargetSignature: "com.acme.(Lib).call00#1",
			Resolution:      graphfrag.ResolutionExact,
			MethodName:      "call00",
			Arity:           1,
			CallSite:        5,
		}},
	}
	depFrag := export.ToFragment(dep)
	depFrag.CryptoOperations = []graphfrag.CryptoOperation{{
		Function:  "com.acme.(Impl00).run#0",
		FindingID: "f-amb",
		RuleID:    "rule.test",
		FilePath:  "com/acme/Impl00.java",
		StartLine: 2,
	}}

	fg := stitchDepFinding(t, root, dep, rootFrag, depFrag, "java")
	if fg.Reachability != graphfrag.ReachabilityUnknown || fg.UnresolvedReason != graphfrag.UnresolvedReasonAmbiguousDispatch {
		t.Fatalf("finding = (%s, %s), want (unknown, %s)", fg.Reachability, fg.UnresolvedReason, graphfrag.UnresolvedReasonAmbiguousDispatch)
	}
}

func TestDispatchHubs_UncalledSyntheticHubDoesNotSeedRootReachability(t *testing.T) {
	// A synthetic hub present in the root fragment with NO incoming call from
	// any real root function must never seed unresolved_dispatch or
	// ambiguous_dispatch reachability into a dependency.
	root := graphfrag.ComponentKey{Purl: "pkg:golang/example.com/app", Version: "1.0.0"}
	dep := graphfrag.ComponentKey{Purl: "pkg:golang/example.com/dep", Version: "1.0.0"}
	hubSig := "example.com/app/iface.(Closer).<dispatch>:no:Close"
	implSig := "example.com/dep/p00.(*Impl).Close"
	rootFrag := graphfrag.Fragment{
		Component: root,
		Functions: []graphfrag.Function{
			{Signature: "example.com/app.Main", FunctionName: "example.com/app.Main"},
			{Signature: hubSig, Abstract: true},
		},
		ExternalCalls: []graphfrag.ExternalCall{
			{Caller: hubSig, TargetSignature: implSig, Resolution: graphfrag.ResolutionNameOnly, MethodName: "Close"},
		},
	}
	depFrag := graphfrag.Fragment{
		Component: dep,
		Functions: []graphfrag.Function{
			{Signature: implSig, FunctionName: "example.com/dep/p00.Impl.Close"},
		},
		CryptoOperations: []graphfrag.CryptoOperation{{
			Function:  implSig,
			FindingID: "f-dead",
			RuleID:    "rule.test",
			FilePath:  "p00/p00.go",
			StartLine: 5,
		}},
	}
	fg := stitchDepFinding(t, root, dep, rootFrag, depFrag, "go")
	if fg.UnresolvedReason == graphfrag.UnresolvedReasonDispatch || fg.UnresolvedReason == graphfrag.UnresolvedReasonAmbiguousDispatch {
		t.Fatalf("uncalled synthetic hub leaked into root seeds: (%s, %s)", fg.Reachability, fg.UnresolvedReason)
	}
}
