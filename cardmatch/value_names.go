// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"strings"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/literal"
)

// heldLiteral is a literal as written and where it starts.
type heldLiteral struct {
	text      string
	line, col int
}

// callLiterals are the LITERAL nodes of one call's arguments.
type callLiterals struct {
	col, endCol int
	nodes       []graphfrag.GraphFragmentRawSource
}

type fileLine struct {
	file string
	line int
}

// literalsByCall indexes the LITERAL nodes of the fragment's call anchors.
func literalsByCall(frag *FragmentJSON) map[fileLine][]callLiterals {
	anchors := frag.Anchors
	if anchors == nil && len(frag.CallAnchors) > 0 {
		if err := json.Unmarshal(frag.CallAnchors, &anchors); err != nil {
			return nil
		}
	}
	out := map[fileLine][]callLiterals{}
	for i := range anchors {
		a := &anchors[i]
		if a.Function < 0 || a.Function >= len(frag.Functions) {
			continue
		}
		var nodes []graphfrag.GraphFragmentRawSource
		for _, slot := range a.ArgumentSources {
			for j := range slot {
				if slot[j].Type == srcLiteral {
					nodes = append(nodes, slot[j])
				}
			}
		}
		if len(nodes) > 0 {
			at := fileLine{frag.Functions[a.Function].FilePath, a.Line}
			out[at] = append(out[at], callLiterals{col: a.StartCol, endCol: a.EndCol, nodes: nodes})
		}
	}
	return out
}

// callNames resolves the names used at one call to the literals they hold,
// from the LITERAL nodes of the call's arguments.
type callNames struct {
	lang string
	line int
	args []heldLiteral          // the container literals the call writes
	held map[string]heldLiteral // the literal each name holds at the call
}

// newCallNames reads the calls at one line of a file; site, when known,
// tells which of them the call is.
func newCallNames(lang string, calls []callLiterals, line int, site *Site) callNames {
	n := callNames{lang: lang, line: line, held: map[string]heldLiteral{}}
	for _, c := range pickCalls(calls, site) {
		for i := range c.nodes {
			node := &c.nodes[i]
			if node.Value != "" {
				n.args = append(n.args, literalOf(node))
			}
			for j := range node.SourceNodes {
				if child := &node.SourceNodes[j]; child.Type == srcLiteral {
					if _, seen := n.held[child.Name]; !seen {
						n.held[child.Name] = literalOf(child)
					}
				}
			}
		}
	}
	return n
}

func literalOf(node *graphfrag.GraphFragmentRawSource) heldLiteral {
	h := heldLiteral{text: node.Value}
	if node.Location != nil {
		h.line, h.col = node.Location.Line, node.Location.Col
	}
	return h
}

// pickCalls are the calls that start where site does, else every call of the line.
func pickCalls(calls []callLiterals, site *Site) []callLiterals {
	if site == nil || !site.ColOK {
		return calls
	}
	var exact, start []callLiterals
	for _, c := range calls {
		if c.col == site.Col {
			start = append(start, c)
			if c.endCol == site.EndCol {
				exact = append(exact, c)
			}
		}
	}
	switch {
	case len(exact) > 0:
		return exact
	case len(start) > 0:
		return start
	}
	return calls
}

// resolve is the literal a name holds at the call (a literal.Resolver).
func (n callNames) resolve(name string) (any, bool) {
	held, ok := n.held[name]
	if !ok {
		return nil, false
	}
	return literal.ParseAt(n.lang, held.text, held.line, held.col)
}

// locate is where text starts: inside the first literal argument of the
// call that holds it, else on the call's line.
func (n callNames) locate(text string) (line, col int) {
	found := false
	for _, b := range n.args {
		if b.line < n.line || (found && b.line >= line) {
			continue
		}
		offset := strings.Index(b.text, text)
		if offset < 0 {
			continue
		}
		before := b.text[:offset]
		found = true
		line = b.line + strings.Count(before, "\n")
		if newline := strings.LastIndex(before, "\n"); newline >= 0 {
			col = offset - newline
		} else {
			col = b.col + offset
		}
	}
	if !found {
		return n.line, 0
	}
	return line, col
}
