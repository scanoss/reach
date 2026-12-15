// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/literal"
)

// callAnchors are the fragment's call anchors, decoded once for the match.
func (fr *Frag) callAnchors(frag *FragmentJSON) []graphfrag.GraphFragmentCallAnchor {
	if !fr.anchorsRead {
		fr.anchorsRead = true
		fr.anchors = frag.Anchors
		if fr.anchors == nil && len(frag.CallAnchors) > 0 {
			if err := json.Unmarshal(frag.CallAnchors, &fr.anchors); err != nil {
				fr.anchors = nil
			}
		}
	}
	return fr.anchors
}

// literalAnchors are the call anchors that carry a LITERAL node. When no
// other reader decoded the anchors, only those are: they are few among many.
func (fr *Frag) literalAnchors(frag *FragmentJSON) []graphfrag.GraphFragmentCallAnchor {
	if fr.anchorsRead || frag.Anchors != nil {
		return fr.callAnchors(frag)
	}
	kind := []byte(`"` + srcLiteral + `"`)
	var each []json.RawMessage
	if !bytes.Contains(frag.CallAnchors, kind) || json.Unmarshal(frag.CallAnchors, &each) != nil {
		return nil
	}
	var out []graphfrag.GraphFragmentCallAnchor
	for _, raw := range each {
		var a graphfrag.GraphFragmentCallAnchor
		if bytes.Contains(raw, kind) && json.Unmarshal(raw, &a) == nil {
			out = append(out, a)
		}
	}
	return out
}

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

// fragmentLiterals indexes the calls of a fragment that carry LITERAL nodes
// (callgraph.WithValueBindings) by place and by the function they are in.
type fragmentLiterals struct {
	byLine     map[fileLine][]*callLiterals
	byFunction map[string][]*callLiterals // by function key
}

func newFragmentLiterals(frag *FragmentJSON, fr *Frag) *fragmentLiterals {
	x := &fragmentLiterals{byLine: map[fileLine][]*callLiterals{}, byFunction: map[string][]*callLiterals{}}
	anchors := fr.literalAnchors(frag)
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
			call := &callLiterals{col: a.StartCol, endCol: a.EndCol, nodes: nodes}
			function := &frag.Functions[a.Function]
			at := fileLine{function.FilePath, a.Line}
			x.byLine[at] = append(x.byLine[at], call)
			x.byFunction[function.Key] = append(x.byFunction[function.Key], call)
		}
	}
	return x
}

// callNames resolves the names a card bound at one call to the literals
// they hold there.
type callNames struct {
	lang string
	line int
	args []heldLiteral          // the list and map literals the call writes
	held map[string]heldLiteral // the literal each name holds at the call
	// near are both of them for the other calls of the function: a card may
	// bind a variable at one of those (`with`).
	nearArgs []heldLiteral
	near     map[string]heldLiteral
}

// names reads the calls at one line of a file; site, when known, tells
// which of them the call is.
func (x *fragmentLiterals) names(lang string, at fileLine, site *Site) callNames {
	n := callNames{lang: lang, line: at.line, held: map[string]heldLiteral{}, near: map[string]heldLiteral{}}
	own := pickCalls(x.byLine[at], site)
	for _, c := range own {
		n.args = c.read(n.args, n.held, nil)
	}
	if site == nil {
		return n
	}
	unsure := map[string]bool{}
	for _, other := range x.byFunction[site.Caller] {
		if !slices.Contains(own, other) {
			n.nearArgs = other.read(n.nearArgs, n.near, unsure)
		}
	}
	for name := range unsure {
		delete(n.near, name)
	}
	return n
}

// read adds the call's own literals to args and the literal of each name to
// held; a name that holds two different literals is noted in unsure.
func (c *callLiterals) read(args []heldLiteral, held map[string]heldLiteral, unsure map[string]bool) []heldLiteral {
	for i := range c.nodes {
		node := &c.nodes[i]
		if node.Value != "" {
			args = append(args, literalOf(node))
		}
		for j := range node.SourceNodes {
			child := &node.SourceNodes[j]
			if child.Type != srcLiteral {
				continue
			}
			lit := literalOf(child)
			if was, seen := held[child.Name]; !seen {
				held[child.Name] = lit
			} else if was != lit && unsure != nil {
				unsure[child.Name] = true
			}
		}
	}
	return args
}

func literalOf(node *graphfrag.GraphFragmentRawSource) heldLiteral {
	h := heldLiteral{text: node.Value}
	if node.Location != nil {
		h.line, h.col = node.Location.Line, node.Location.Col
	}
	return h
}

// pickCalls are the calls that start where site does, else every call of the line.
func pickCalls(calls []*callLiterals, site *Site) []*callLiterals {
	if site == nil || !site.ColOK {
		return calls
	}
	var exact, start []*callLiterals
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

// resolve is the literal a name holds at the call, else at the other calls
// of its function when they agree (a literal.Resolver).
func (n callNames) resolve(name string) (any, bool) {
	held, ok := n.held[name]
	if !ok {
		held, ok = n.near[name]
	}
	if !ok || held.text == "" { // no text: the name is read, its value not known
		return nil, false
	}
	return literal.ParseAt(n.lang, held.text, held.line, held.col)
}

// locate is where text starts: inside the literal argument that holds it,
// of the call first, else on the call's line.
func (n callNames) locate(text string) (line, col int) {
	for _, args := range [][]heldLiteral{n.args, n.nearArgs} {
		for _, b := range args {
			offset := strings.Index(b.text, text)
			if offset < 0 {
				continue
			}
			before := b.text[:offset]
			if newline := strings.LastIndex(before, "\n"); newline >= 0 {
				return b.line + strings.Count(before, "\n"), offset - newline
			}
			return b.line, b.col + offset
		}
	}
	return n.line, 0
}
