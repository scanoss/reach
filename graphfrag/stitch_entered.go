// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

// A component is entered when code of it can run on the application's
// behalf: a route from any root-fragment function reaches one of its
// functions, over every edge kind the stitch builds (traversed, ambiguous
// dispatch, name_only, classpath), or a call anywhere in the closure names
// one of its functions, also one the stitch refuses to traverse. The answer
// over-approximates on purpose: a consumer reads "not entered" as proof that
// none of the component's code runs, also code its graph does not hold.

// enteredComponents computes the components entered from root.
func enteredComponents(
	root ComponentKey,
	closure []ComponentKey,
	fragments map[ComponentKey]Fragment,
	functionsBySignature, functionsByCanonicalSignature map[string][]graphNode,
	edges ...map[graphNode][]adjacencyEdge,
) map[ComponentKey]bool {
	rootFragment := fragments[root]
	seeds := make(map[graphNode]bool, len(rootFragment.Functions))
	for i := range rootFragment.Functions {
		seeds[graphNode{Component: root, Function: rootFragment.Functions[i].Signature}] = true
	}
	entered := map[ComponentKey]bool{}
	for node := range forwardReachableSetOver(seeds, edges...) {
		if node.Component != root {
			entered[node.Component] = true
		}
	}
	for _, key := range closure {
		for _, call := range fragments[key].ExternalCalls {
			for _, nodes := range [][]graphNode{functionsBySignature[call.TargetSignature], functionsByCanonicalSignature[call.TargetCanonicalSignature]} {
				for _, node := range nodes {
					if node.Component != key && node.Component != root {
						entered[node.Component] = true
					}
				}
			}
		}
	}
	return entered
}

// Entered reports whether code of component can run on the application's
// behalf (see enteredComponents). True when the stitch did not compute it
// (StitchOptions.EnteredComponents unset): every component may be entered.
func (r *Result) Entered(component ComponentKey) bool {
	return r.enteredComponents == nil || r.enteredComponents[component]
}
