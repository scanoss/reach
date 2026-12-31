// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"fmt"
	"testing"
)

func nameOnlyFanout(callers, methods int) (ComponentKey, DependencyGraph, map[ComponentKey]Fragment) {
	root := ComponentKey{Purl: "pkg:generic/project"}
	dep := ComponentKey{Purl: "pkg:maven/example/backend", Version: "1"}
	app, lib := Fragment{Component: root}, Fragment{Component: dep}
	for i := range callers {
		caller := fmt.Sprintf("app.(User%d).run#0", i)
		app.Functions = append(app.Functions, Function{Signature: caller})
		for line := range 2 {
			app.ExternalCalls = append(app.ExternalCalls, ExternalCall{
				Caller: caller, TargetSignature: "unknown.(Type).get#0", Resolution: ResolutionNameOnly,
				MethodName: "get", CallSite: line + 1,
			})
		}
	}
	for i := range methods {
		sig := fmt.Sprintf("backend.(Item%d).get#0", i)
		lib.Functions = append(lib.Functions, Function{Signature: sig})
	}
	return root, DependencyGraph{root: {dep}}, map[ComponentKey]Fragment{root: app, dep: lib}
}

func guessedEdges(root ComponentKey, deps DependencyGraph, fragments map[ComponentKey]Fragment) map[graphNode][]adjacencyEdge {
	closure := dependencyClosure(root, deps)
	bySig, byCanon, surfaces, aliases := indexFunctions(closure, fragments)
	_, _, guesses := buildAdjacency(closure, deps, fragments, bySig, byCanon, indexFunctionsByNode(closure, fragments),
		surfaces, aliases, nil, StitchOptions{}, func(ComponentKey) bool { return false }, nil, &suppressionLog{})
	return guesses
}

func TestNameOnlyFanout(t *testing.T) {
	const callers, methods = 80, 120
	root, deps, fragments := nameOnlyFanout(callers, methods)
	dep := deps[root][0]
	guesses := guessedEdges(root, deps, fragments)
	count := 0
	for _, edges := range guesses {
		count += len(edges)
	}
	if count > callers+methods {
		t.Errorf("stored %d guessed edges, want at most %d for repeated lookups", count, callers+methods)
	}
	for _, caller := range fragments[root].Functions {
		seen := forwardReachableSetOver(map[graphNode]bool{{Component: root, Function: caller.Signature}: true}, guesses)
		for _, fn := range fragments[dep].Functions {
			if !seen[graphNode{Component: dep, Function: fn.Signature}] {
				t.Fatalf("%s lost candidate %s", caller.Signature, fn.Signature)
			}
		}
	}
	lib := fragments[dep]
	lib.CryptoOperations = []CryptoOperation{{Function: lib.Functions[0].Signature, FindingID: "sink"}}
	fragments[dep] = lib
	res, err := StitchWithOptions(root, deps, fragments, StitchOptions{EntryRootedOnly: true, EnteredComponents: true})
	if err != nil {
		t.Fatal(err)
	}
	if !res.Entered(dep) || !res.unresolvedDispatchOps[graphNode{Component: dep, Function: lib.Functions[0].Signature}] {
		t.Fatal("a name-only route must still mark the component entered and the finding unresolved")
	}
	if len(res.Suppressed) != 2*callers {
		t.Fatalf("got %d suppression records, want one per site", len(res.Suppressed))
	}
	for _, call := range res.Suppressed {
		if len(call.Candidates) != methods {
			t.Fatalf("suppressed %d candidates, want %d", len(call.Candidates), methods)
		}
		for _, k := range call.Candidates {
			if k != dep {
				t.Fatalf("unexpected candidate %s", k)
			}
		}
	}
}

func BenchmarkNameOnlyFanout(b *testing.B) {
	root, deps, fragments := nameOnlyFanout(256, 512)
	b.ReportAllocs()
	for b.Loop() {
		guessedEdges(root, deps, fragments)
	}
}

func TestNameOnlyHubDoesNotChangeResolution(t *testing.T) {
	root, deps, fragments := nameOnlyFanout(2, 24)
	dep := deps[root][0]
	lib := fragments[dep]
	app := fragments[root]
	// Component and arity are both part of the scope. A concrete name
	// takes precedence even after another call populated the hub.
	other := ComponentKey{Purl: dep.Purl, Version: "2"}
	fragments[other] = Fragment{Component: other, Functions: lib.Functions}
	lib.Functions = append(lib.Functions, Function{Signature: "backend.(Else).get#1"})
	fragments[dep] = lib
	app.ExternalCalls = app.ExternalCalls[:3]
	app.ExternalCalls[2].TargetSignature = lib.Functions[0].Signature
	fragments[root] = app
	// Place a second component with the same method names in the closure,
	// outside the direct dependency scope of the root.
	deps[dep] = []ComponentKey{other}
	guesses := guessedEdges(root, deps, fragments)
	first := graphNode{Component: root, Function: app.Functions[0].Signature}
	second := graphNode{Component: root, Function: app.Functions[1].Signature}
	seen := forwardReachableSetOver(map[graphNode]bool{first: true}, guesses)
	for n := range seen {
		if n.Component == other || n.Function == "backend.(Else).get#1" {
			t.Fatalf("out-of-scope method entered through the hub: %+v", n)
		}
	}
	only := graphNode{Component: dep, Function: lib.Functions[0].Signature}
	if len(guesses[second]) != 1 || guesses[second][0].target != only {
		t.Fatalf("concrete name picked up unrelated methods: %v", guesses[second])
	}

	// A constructed receiver is narrowed against real nodes, including
	// when the method has been looked up before without a receiver.
	methods := nameOnlyMethods{
		component: root, scope: componentSet(deps[root]),
		methods: indexFunctionsByMethodArity(indexFunctionsByNode(dependencyClosure(root, deps), fragments)),
		guesses: make(map[graphNode][]adjacencyEdge),
	}
	e := callEdge{method: "get", target: "any.get#0", resolution: ResolutionNameOnly}
	if hit := methods.lookup(e); len(hit.nodes) != 1 || !isNameOnlyHub(hit.nodes[0]) {
		t.Fatal("expected a shared lookup")
	}
	e.receiverConstructed, e.receiverPackage, e.resolvedReceiverType = true, "backend", "Item0"
	if got, ok := constructedTarget(&e, methods.lookup(e).nodes); !ok || got != only {
		t.Fatalf("lost constructed receiver, got %v, %v", got, ok)
	}
}

func TestNameOnlyLeavesOtherEcosystemsAndSmallSetsAlone(t *testing.T) {
	for _, tc := range []struct {
		purl string
		n    int
	}{
		{"pkg:golang/example.org/project", 40},
		{"pkg:maven/example/small", 16},
		{"pkg:npm/example", 40},
	} {
		key := ComponentKey{Purl: tc.purl}
		m := nameOnlyMethods{scope: map[ComponentKey]bool{key: true}, guesses: make(map[graphNode][]adjacencyEdge)}
		e := callEdge{method: "apply", target: "any.apply#0", resolution: ResolutionNameOnly}
		nodes := make([]graphNode, tc.n)
		for i := range nodes {
			nodes[i] = graphNode{Component: key, Function: fmt.Sprintf("p.(T%d).apply#0", i)}
		}
		m.methods = map[string][]graphNode{nameOnlyLookupKey(e): nodes}
		if got := m.lookup(e); len(got.nodes) != tc.n || len(m.guesses) > 0 {
			t.Errorf("%s unexpectedly shared a hub", tc.purl)
		}
	}
}

func TestNameOnlyHubDoesNotActivateEntries(t *testing.T) {
	root, deps, fragments := nameOnlyFanout(1, 25)
	dep := deps[root][0]
	guesses := guessedEdges(root, deps, fragments)
	roots := []graphNode{{Component: root, Function: fragments[root].Functions[0].Signature}}
	rules := []ActivatedEntry{{Functions: []string{fragments[dep].Functions[1].Signature}, WhenCalled: []string{"*:get#0"}}}
	if got := activatedEntries(root, []ComponentKey{root, dep}, fragments, roots, rules, guesses); len(got) != 0 {
		t.Errorf("synthetic hub activated %v", got)
	}
	rules[0].WhenCalled = []string{"backend.(Item0).get#0"}
	if got := activatedEntries(root, []ComponentKey{root, dep}, fragments, roots, rules, guesses); len(got) != 1 {
		t.Errorf("real candidate did not activate an entry: %v", got)
	}
}
