// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"github.com/scanoss/reach/graphfrag"
)

// BuildGraphFragmentValueBindings is the graph's value bindings by file path
// relative to the component root, as functions name their files.
func BuildGraphFragmentValueBindings(ctx *Context) map[string][]graphfrag.GraphFragmentValueBinding {
	out := make(map[string][]graphfrag.GraphFragmentValueBinding, len(ctx.Graph.ValueBindings))
	for path, bindings := range ctx.Graph.ValueBindings {
		entries := make([]graphfrag.GraphFragmentValueBinding, len(bindings))
		for i, b := range bindings {
			entries[i] = graphfrag.GraphFragmentValueBinding{
				Name: b.Name, Line: b.Line, Col: b.Col, Text: b.Text, Kind: b.Kind,
				FuncStart: b.FuncStart, FuncEnd: b.FuncEnd, BlockEnd: b.BlockEnd, LoopStart: b.LoopStart, LoopEnd: b.LoopEnd,
			}
		}
		out[NormalizeExportPath(ctx, path).FilePath] = entries
	}
	return out
}
