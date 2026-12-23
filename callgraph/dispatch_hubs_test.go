// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"fmt"
	"strings"
	"testing"
)

func TestDispatchHubs_GoCrossPackageOverCapStaysLinear(t *testing.T) {
	const numCallers = 30
	const numImpls = 30

	files := map[string]string{
		"iface/iface.go": "package iface\n\ntype Closer interface { Close() error }\n",
	}
	var appSrc strings.Builder
	appSrc.WriteString("package app\n\nimport \"example.com/m/iface\"\n\n")
	for i := range numCallers {
		fmt.Fprintf(&appSrc, "func Caller%02d(c iface.Closer) error { return c.Close() }\n", i)
	}
	files["app/app.go"] = appSrc.String()

	for i := range numImpls {
		pkg := fmt.Sprintf("p%02d", i)
		files[pkg+"/"+pkg+".go"] = fmt.Sprintf(
			"package %s\n\ntype Impl struct{}\n\nfunc (t *Impl) Close() error { return nil }\n",
			pkg,
		)
	}

	g := buildGoTree(t, files)

	// Cartesian expansion would create numCallers*numImpls = 900 name_only edges
	// alone; hub routing keeps total EdgeResolutions O(numCallers + numImpls).
	if got := len(g.EdgeResolutions); got >= numCallers*numImpls/2 {
		t.Fatalf("EdgeResolutions = %d, want O(callers+impls) << %d", got, numCallers*numImpls)
	}

	hubCount := 0
	for _, fn := range g.Functions {
		if IsSyntheticDispatchHub(fn.ID) {
			hubCount++
		}
	}
	if hubCount != 1 {
		t.Fatalf("synthetic hub count = %d, want 1", hubCount)
	}

	// Backward tracing from an implementer must still reach callers through the
	// hub at RouteEvidenceNameOnly, never Direct or Dispatch, and must NOT stop
	// at the synthetic hub even when the hub's package is in userPackages.
	tracer := NewTracer(g, "/")
	target := FunctionID{Package: "example.com/m/p00", Type: "*Impl", Name: "Close"}
	userPkgs := map[string]bool{
		"example.com/m/app":   true,
		"example.com/m/iface": true,
	}
	tr := tracer.TraceBackCondensed(target, userPkgs, 10, 50)
	if tr.Evidence != RouteEvidenceNameOnly {
		t.Fatalf("evidence = %q, want %q", tr.Evidence, RouteEvidenceNameOnly)
	}
	if len(tr.Chains) == 0 {
		t.Fatalf("expected backward chains from %s to app callers, got none", target)
	}
	for _, ch := range tr.Chains {
		if IsSyntheticDispatchHub(ch.Steps[0].Function) {
			t.Fatalf("chain stopped at synthetic hub instead of real caller: %+v", ch.Steps)
		}
		if ch.Steps[0].Function.Package != "example.com/m/app" {
			t.Fatalf("unexpected chain root %s, want package example.com/m/app", ch.Steps[0].Function)
		}
	}
}

func TestDispatchHubs_JavaInterfaceDispatchAndPassthrough(t *testing.T) {
	const numCallers = 25
	const numImpls = 25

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

	var app strings.Builder
	app.WriteString("package com.acme;\npublic class App {\n")
	for i := range numCallers {
		fmt.Fprintf(&app, "  public void call%02d(Worker w) { w.run(); }\n", i)
	}
	app.WriteString("  public void passThrough(Worker w) { w.run(); }\n")
	app.WriteString("  public void concreteCaller() { passThrough(new Impl00()); }\n")
	app.WriteString("}\n")
	files["com/acme/App.java"] = app.String()

	g := buildJavaGraph(t, files)

	// Cartesian expansion would create >= 26*25 = 650 interface_dispatch edges.
	// Hub routing keeps total EdgeResolutions O(callers + impls).
	if got := len(g.EdgeResolutions); got >= numCallers*numImpls/2 {
		t.Fatalf("EdgeResolutions = %d, want O(callers+impls) << %d", got, numCallers*numImpls)
	}

	// Pass-through parameter dispatch must still resolve concreteCaller -> Impl00.run#0
	// directly as EdgeKindExact even though Worker.run#0 is hub-routed.
	impl00 := "com.acme.(Impl00).run#0"
	concreteCaller := "com.acme.(App).concreteCaller#0"
	if !hasCaller(g, impl00, concreteCaller) {
		t.Fatalf("passthrough bypass missing: %s not in Callers[%s] (callers=%v)", concreteCaller, impl00, g.Callers[impl00])
	}

	// Generic callers must still reach Impl01.run#0 at RouteEvidenceDispatch.
	tracer := NewTracer(g, ".")
	target := FunctionID{Package: "com.acme", Type: "Impl01", Name: "run#0"}
	tr := tracer.TraceBackCondensed(target, map[string]bool{"com.acme": true}, 10, 50)
	if tr.Evidence != RouteEvidenceDispatch {
		t.Fatalf("evidence = %q, want %q", tr.Evidence, RouteEvidenceDispatch)
	}
	if len(tr.Chains) == 0 {
		t.Fatalf("expected dispatch chains to %s", target)
	}
}

func TestDispatchHubs_JavaZeroArityStaticMethodReferenceDoesNotFanOut(t *testing.T) {
	const numModels = 30

	files := make(map[string]string, numModels+1)
	for i := range numModels {
		name := fmt.Sprintf("Model%02d", i)
		files["com/acme/model/"+name+".java"] = fmt.Sprintf(`package com.acme.model;
import external.SdkPojo;
public final class %s implements SdkPojo {
  public static Object builder() { return null; }
}
`, name)
	}
	var reg strings.Builder
	reg.WriteString("package com.acme.model;\nimport java.util.function.Supplier;\npublic class Registry {\n")
	reg.WriteString("  static void register(Supplier<Object> s) {}\n")
	reg.WriteString("  public void init() {\n")
	for i := range numModels {
		fmt.Fprintf(&reg, "    register(Model%02d::builder);\n", i)
	}
	reg.WriteString("  }\n}\n")
	files["com/acme/model/Registry.java"] = reg.String()

	g := buildJavaGraph(t, files)

	// No Model::builder reference should fan out to unrelated models via name_only.
	for _, res := range g.EdgeResolutions {
		if res.Kind == EdgeKindNameOnly && res.MethodName == "builder" {
			t.Fatalf("unexpected name_only fan-out on static 0-arity builder(): %+v", res)
		}
	}
	if got := len(g.EdgeResolutions); got > numModels*4 {
		t.Fatalf("EdgeResolutions = %d, want <= %d (no Cartesian builder fan-out)", got, numModels*4)
	}
}

func TestDispatchHubs_JavaAbstractInheritedStaysLinearAndPreservesExternal(t *testing.T) {
	const numCallers = 25
	const numSubclasses = 25
	const numUnrelated = 25

	files := map[string]string{
		// Extends an unindexed JDK interface so next#0 is inherited, not declared on MyIter.
		"com/acme/MyIter.java": "package com.acme;\nimport java.util.Iterator;\npublic interface MyIter extends Iterator<String> { void tag(); }\n",
	}
	for i := range numSubclasses {
		name := fmt.Sprintf("SubIter%02d", i)
		files["com/acme/"+name+".java"] = fmt.Sprintf(
			"package com.acme;\npublic class %s implements MyIter { public void tag() {} public String next() { return \"\"; } }\n",
			name,
		)
	}
	for i := range numUnrelated {
		name := fmt.Sprintf("Other%02d", i)
		files["com/acme/"+name+".java"] = fmt.Sprintf(
			"package com.acme;\nimport java.io.Serializable;\npublic class %s implements Serializable { public String next() { return \"\"; } }\n",
			name,
		)
	}
	var app strings.Builder
	app.WriteString("package com.acme;\npublic class App {\n")
	for i := range numCallers {
		fmt.Fprintf(&app, "  public String use%02d(MyIter it) { return it.next(); }\n", i)
	}
	app.WriteString("}\n")
	files["com/acme/App.java"] = app.String()

	g := buildJavaGraph(t, files)

	// Undeclared inherited method must stay absent from graph.Functions so
	// fragbuild keeps emitting ExternalCalls for cross-component resolution.
	if _, exists := g.Functions["com.acme.(MyIter).next#0"]; exists {
		t.Fatalf("undeclared inherited method MyIter.next#0 must not be added directly to graph.Functions")
	}

	// Cartesian expansion would be 25 * 50 = 1,250 edges; hubs keep it linear.
	if got := len(g.EdgeResolutions); got >= numCallers*(numSubclasses+numUnrelated)/2 {
		t.Fatalf("EdgeResolutions = %d, want O(callers+targets) << %d", got, numCallers*(numSubclasses+numUnrelated))
	}

	// Proven subtype reaches at RouteEvidenceDispatch; unrelated incomplete class reaches at RouteEvidenceNameOnly.
	tracer := NewTracer(g, ".")
	trSub := tracer.TraceBackCondensed(
		FunctionID{Package: "com.acme", Type: "SubIter00", Name: "next#0"},
		map[string]bool{"com.acme": true}, 10, 10,
	)
	if trSub.Evidence != RouteEvidenceDispatch {
		t.Fatalf("subtype evidence = %q, want %q", trSub.Evidence, RouteEvidenceDispatch)
	}
	trOther := tracer.TraceBackCondensed(
		FunctionID{Package: "com.acme", Type: "Other00", Name: "next#0"},
		map[string]bool{"com.acme": true}, 10, 10,
	)
	if trOther.Evidence != RouteEvidenceNameOnly {
		t.Fatalf("unrelated incomplete class evidence = %q, want %q", trOther.Evidence, RouteEvidenceNameOnly)
	}
}
