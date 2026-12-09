// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"sort"
	"strings"
)

// inheritJavaNamedValues records, under each source type's own key, the
// constants it inherits from its source supertypes, so a bare `NAME` or a
// `Sub.NAME` used in or through a subclass folds to the value its superclass
// or interface declares, as javac inlines it. The nearest supertype declaring
// the name wins; two supertypes at the same distance declaring it with
// different values leave it unresolved, as does a supertype entry naming
// more than one declared source type. A private constant is not inherited,
// and it still hides the name from the supertypes above it.
func inheritJavaNamedValues(graph *CallGraph) {
	if graph == nil || len(graph.NamedValues) == 0 || len(graph.SourceSupertypes) == 0 {
		return
	}
	members := make(map[string]map[string]string)
	for key := range graph.NamedValues {
		dot := strings.LastIndex(key, ".")
		if dot <= 0 || strings.Contains(key[dot:], "(") {
			continue
		}
		owner := key[:dot]
		if members[owner] == nil {
			members[owner] = make(map[string]string)
		}
		members[owner][key[dot+1:]] = key
	}
	types := make([]string, 0, len(graph.SourceSupertypes))
	for typ := range graph.SourceSupertypes {
		types = append(types, typ)
	}
	sort.Strings(types)
	inherited := make(map[string]NamedValue)
	for _, typ := range types {
		decided := make(map[string]bool, len(members[typ]))
		for name := range members[typ] {
			decided[name] = true
		}
		seen := map[string]bool{typ: true}
		level := javaDeclaredSupertypes(graph, typ, seen)
		for len(level) > 0 {
			found := make(map[string]string)
			ambiguous := make(map[string]bool)
			var next []string
			for _, super := range level {
				for name, key := range members[super] {
					if decided[name] {
						continue
					}
					if prior, ok := found[name]; ok && prior != key && !sameJavaNamedValue(graph.NamedValues[prior], graph.NamedValues[key]) {
						ambiguous[name] = true
					}
					found[name] = key
				}
				next = append(next, javaDeclaredSupertypes(graph, super, seen)...)
			}
			for name, key := range found {
				decided[name] = true
				if !ambiguous[name] && !graph.NamedValues[key].javaPrivate {
					inherited[typ+"."+name] = graph.NamedValues[key]
				}
			}
			level = next
		}
	}
	for key, value := range inherited {
		graph.NamedValues[key] = value
	}
}

// javaDeclaredSupertypes lists the direct supertypes of typ the scan
// declares, skipping any entry whose alternatives name more than one of them.
func javaDeclaredSupertypes(graph *CallGraph, typ string, seen map[string]bool) []string {
	var out []string
	for _, entry := range graph.SourceSupertypes[typ] {
		declared := ""
		for _, alt := range strings.Split(entry, javaSupertypeAlternatives) {
			if _, ok := graph.SourceSupertypes[alt]; !ok {
				continue
			}
			if declared != "" {
				declared = ""
				break
			}
			declared = alt
		}
		if declared != "" && !seen[declared] {
			seen[declared] = true
			out = append(out, declared)
		}
	}
	return out
}

func sameJavaNamedValue(a, b NamedValue) bool {
	return a.ref == nil && b.ref == nil && a.Value == b.Value
}
