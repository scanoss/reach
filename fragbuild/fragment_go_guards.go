// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"slices"
	"strings"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"
)

// BuildGraphFragmentGoGuards is the conditions stretches of each Go function
// run under, by function in functionIndex order.
func BuildGraphFragmentGoGuards(ctx *Context, functionIndex map[string]int) []graphfrag.GraphFragmentGoGuards {
	byFunction := GoGuardsByFunction(ctx.Graph)
	if len(byFunction) == 0 {
		return nil
	}
	out := make([]graphfrag.GraphFragmentGoGuards, 0, len(byFunction))
	for key, guards := range byFunction {
		if index, ok := functionIndex[key]; ok {
			out = append(out, graphfrag.GraphFragmentGoGuards{Function: index, Guards: guards})
		}
	}
	slices.SortFunc(out, func(a, b graphfrag.GraphFragmentGoGuards) int { return a.Function - b.Function })
	return out
}

// GoGuardsByFunction groups a live graph's guards by function key, in source
// order.
func GoGuardsByFunction(graph *callgraph.CallGraph) map[string][]graphfrag.GraphFragmentGoGuard {
	if graph == nil || len(graph.GoGuards) == 0 {
		return nil
	}
	out := make(map[string][]graphfrag.GraphFragmentGoGuard)
	for path, guards := range graph.GoGuards {
		for i := range guards {
			g := &guards[i]
			// The guards of a declaration the build dropped would match lines of
			// the file it kept.
			if decl := graph.Functions[g.Function]; decl == nil || decl.FilePath != path {
				continue
			}
			out[g.Function] = append(out[g.Function], graphfrag.GraphFragmentGoGuard{
				Kind: g.Kind, Expression: g.Expression, Subject: g.Subject, Negated: g.Negated, Line: g.Line,
				StartLine: g.StartLine, StartCol: g.StartCol, EndLine: g.EndLine, EndCol: g.EndCol,
			})
		}
	}
	for _, guards := range out {
		slices.SortStableFunc(guards, func(a, b graphfrag.GraphFragmentGoGuard) int {
			if a.StartLine != b.StartLine {
				return a.StartLine - b.StartLine
			}
			if a.StartCol != b.StartCol {
				return a.StartCol - b.StartCol
			}
			// The wider stretch is the outer one.
			if a.EndLine != b.EndLine {
				return b.EndLine - a.EndLine
			}
			if a.Line != b.Line {
				return a.Line - b.Line
			}
			return strings.Compare(a.Kind, b.Kind)
		})
	}
	return out
}
