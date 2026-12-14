// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

// splitRubyDispatch separates ambiguous Ruby calls in the scratch slice from
// collectCallEdges. Its first len(internal) entries correspond to internal in
// order. Ruby can mark several methods exact for one expression, even with
// different declared arities. Only a complete source span identifies a site.
func splitRubyDispatch(edges []callEdge, internal []InternalEdge) ([]callEdge, [][]callEdge) {
	type site struct {
		caller                    string
		line, start, endLine, end int
	}
	span := func(e InternalEdge) site {
		end := e.EndLine
		if end == 0 {
			end = e.CallSite
		}
		return site{e.Caller, e.CallSite, e.StartCol, end, e.EndCol}
	}
	first := make(map[site]string)
	groups := make(map[site]int)
	var conflicts [][]callEdge
	for _, e := range internal {
		if e.Resolution != ResolutionExact || e.Caller == "" || e.Callee == "" {
			continue
		}
		s := span(e)
		if s.line < 1 || s.start < 1 || s.end < 1 || s.endLine < s.line || (s.endLine == s.line && s.end <= s.start) {
			continue
		}
		if callee := first[s]; callee == "" {
			first[s] = e.Callee
		} else if callee != e.Callee {
			if _, seen := groups[s]; !seen {
				groups[s] = len(conflicts)
				conflicts = append(conflicts, nil)
			}
		}
	}
	if len(conflicts) == 0 {
		return edges, nil
	}
	kept := edges[:0]
	for i, e := range internal {
		if j, conflict := groups[span(e)]; conflict && e.Resolution == ResolutionExact {
			conflicts[j] = append(conflicts[j], edges[i])
		} else {
			kept = append(kept, edges[i])
		}
	}
	return append(kept, edges[len(internal):]...), conflicts
}
