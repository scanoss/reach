// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "strings"

// The application fragment has a generic purl even for a Java project.
// Collapse only lookups into Java methods. Other ecosystems can refine the
// candidates per call site or need the caller's package to infer init edges.
const javaNameOnlyHubPrefix = "\x00java-name-only:"

// nameOnlyMethods belongs to one component and one fixed dependency scope.
// The last resort for an untyped call is the same list of methods for every
// occurrence of a name and arity. Common names can have thousands of matches.
// Route them through a shared node in the guess-only walk. No typed traversal,
// selector, chain or suppression record sees that node.
type nameOnlyMethods struct {
	component ComponentKey
	scope     map[ComponentKey]bool
	methods   map[string][]graphNode
	local     map[string]bool
	guesses   map[graphNode][]adjacencyEdge
	hubs      map[string]edgeTargets
}

func (m *nameOnlyMethods) lookup(e callEdge) edgeTargets {
	k := nameOnlyLookupKey(e)
	// A constructed receiver can turn a guess into one typed edge. The
	// disambiguator must see all real candidates, even after a cache hit.
	if !e.receiverConstructed {
		if hit, ok := m.hubs[k]; ok {
			return hit
		}
	}
	var targets edgeTargets
	for _, callee := range m.methods[k] {
		if m.scope[callee.Component] {
			targets.nodes = append(targets.nodes, callee)
		}
	}
	if m.guesses == nil || e.receiverConstructed || len(targets.nodes) <= 16 {
		return targets
	}
	for _, node := range targets.nodes {
		if EcosystemForPurl(node.Component.Purl) != "java" {
			return targets
		}
	}
	hub := graphNode{Component: m.component, Function: javaNameOnlyHubPrefix + k}
	if m.local[hub.Function] {
		return targets
	}
	out := make([]adjacencyEdge, len(targets.nodes))
	for i, node := range targets.nodes {
		out[i] = adjacencyEdge{target: node, resolution: ResolutionNameOnly}
	}
	m.guesses[hub] = out
	if m.hubs == nil {
		m.hubs = make(map[string]edgeTargets)
	}
	hit := edgeTargets{nodes: []graphNode{hub}, candidateComponents: candidateComponents(targets.nodes)}
	m.hubs[k] = hit
	return hit
}

func isNameOnlyHub(n graphNode) bool {
	return isGoStdlibCallbackHub(n) || strings.HasPrefix(n.Function, javaNameOnlyHubPrefix)
}
