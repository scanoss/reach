// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"sort"
	"strings"
)

// ActivatedEntry is code of a dependency that a framework's runtime calls
// itself once the application has started the framework: the request filter
// an auto-configuration registers, the embedded server a boot application
// starts, the handler a static route installs. No call edge of the closure
// leads to it, because the call goes through the framework's reflection,
// configuration or event loop.
//
// Functions, WhenCalled and WhenPresent are patterns in which "*" stands for
// any run of characters and everything else is literal (function keys hold
// parentheses and brackets).
type ActivatedEntry struct {
	// Functions are the graph keys of the dependency functions the framework
	// calls.
	Functions []string
	// WhenCalled are function keys of which the application must reach at
	// least one: the call that starts the framework or installs the handler.
	// A rule without one never activates.
	WhenCalled []string
	// WhenPresent are versionless purls that must all be in the closure: the
	// framework registers the code only when they are on the classpath.
	WhenPresent []string
}

// activatedEntries returns the dependency functions of the closure that the
// rules activate. A rule is active when the application's roots, or the
// entries already activated, reach a function it names in WhenCalled over any
// edge, typed, ambiguous or
// name-only (whether the framework starts is a may question: if the
// application may start it, the entries may run), and every component of
// WhenPresent is in the closure. Root-component functions are never returned:
// the application's own entries are its fragment's.
func activatedEntries(
	root ComponentKey,
	closure []ComponentKey,
	fragments map[ComponentKey]Fragment,
	roots []graphNode,
	rules []ActivatedEntry,
	walk ...map[graphNode][]adjacencyEdge,
) []graphNode {
	if len(rules) == 0 || len(roots) == 0 {
		return nil
	}
	present := make(map[string]bool, len(closure))
	for _, key := range closure {
		present[key.Purl] = true
	}
	var candidates []ActivatedEntry
	for _, rule := range rules {
		if len(rule.WhenCalled) == 0 || len(rule.Functions) == 0 {
			continue
		}
		all := true
		for _, purl := range rule.WhenPresent {
			all = all && present[purl]
		}
		if all {
			candidates = append(candidates, rule)
		}
	}
	if len(candidates) == 0 {
		return nil
	}

	// An activated entry may itself start more of the framework (the handler a
	// static route installs creates the response the server then prepares), so
	// activation runs to a fixpoint, each round walking from the roots and the
	// entries activated so far.
	starts := append([]graphNode(nil), roots...)
	active := make([]bool, len(candidates))
	var out []graphNode
	for {
		reached := reachedFromRoots(starts, walk...)
		var added []graphNode
		for i, rule := range candidates {
			if active[i] || !reachesAny(reached, rule.WhenCalled) {
				continue
			}
			active[i] = true
			added = append(added, ruleFunctions(root, closure, fragments, rule)...)
		}
		if len(added) == 0 {
			break
		}
		out = append(out, added...)
		starts = append(starts, added...)
	}
	out = uniqueNodes(out)
	sort.Slice(out, func(i, j int) bool { return nodeLess(out[i], out[j]) })
	return out
}

// ruleFunctions returns the dependency functions of the closure one rule
// names; root-component functions never.
func ruleFunctions(root ComponentKey, closure []ComponentKey, fragments map[ComponentKey]Fragment, rule ActivatedEntry) []graphNode {
	var out []graphNode
	for _, key := range closure {
		if key == root {
			continue
		}
		fragment := fragments[key]
		for i := range fragment.Functions {
			if sig := fragment.Functions[i].Signature; matchesAnyPattern(rule.Functions, sig) {
				out = append(out, graphNode{Component: key, Function: sig})
			}
		}
	}
	return out
}

func uniqueNodes(nodes []graphNode) []graphNode {
	seen := make(map[graphNode]bool, len(nodes))
	out := nodes[:0]
	for _, n := range nodes {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// reachedFromRoots is every node a forward walk from roots reaches over the
// union of the adjacency maps.
func reachedFromRoots(roots []graphNode, walk ...map[graphNode][]adjacencyEdge) map[graphNode]bool {
	seen := make(map[graphNode]bool, len(roots))
	queue := make([]graphNode, 0, len(roots))
	for _, r := range roots {
		if !seen[r] {
			seen[r] = true
			queue = append(queue, r)
		}
	}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, adjacency := range walk {
			for _, edge := range adjacency[cur] {
				if !seen[edge.target] {
					seen[edge.target] = true
					queue = append(queue, edge.target)
				}
			}
		}
	}
	return seen
}

func reachesAny(reached map[graphNode]bool, patterns []string) bool {
	for node := range reached {
		if isGoStdlibCallbackHub(node) || isSyntheticDispatchHubSignature(node.Function) {
			continue
		}
		if matchesAnyPattern(patterns, node.Function) {
			return true
		}
	}
	return false
}

func matchesAnyPattern(patterns []string, key string) bool {
	for _, p := range patterns {
		if matchFunctionPattern(p, key) {
			return true
		}
	}
	return false
}

// matchFunctionPattern reports whether key matches pattern, in which "*"
// matches any run of characters and every other character only itself.
func matchFunctionPattern(pattern, key string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == key
	}
	if !strings.HasPrefix(key, parts[0]) {
		return false
	}
	key = key[len(parts[0]):]
	last := parts[len(parts)-1]
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(key, part)
		if i < 0 {
			return false
		}
		key = key[i+len(part):]
	}
	return len(key) >= len(last) && strings.HasSuffix(key, last)
}
