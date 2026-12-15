// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"slices"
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

// fragmentLiterals indexes the calls of a fragment that carry LITERAL nodes
// (callgraph.WithValueBindings) by place and by the function they are in.
type fragmentLiterals struct {
	byLine     map[fileLine][]*callLiterals
	byFunction map[string][]*callLiterals // by function key
	// calls and parsed keep what was read once: findings share calls, and
	// calls share the literals of the names they read.
	calls  map[callKey]*callNames
	parsed map[literalKey]parsedLiteral
}

type callKey struct {
	at           fileLine
	caller       string
	col, endCol  int
	exact, sited bool
}

type literalKey struct {
	lang, text string
	line, col  int
}

type parsedLiteral struct {
	value any
	ok    bool
}

// parse is literal.ParseAt, read once for the fragment.
func (x *fragmentLiterals) parse(lang, text string, line, col int) (any, bool) {
	key := literalKey{lang, text, line, col}
	p, done := x.parsed[key]
	if !done {
		p.value, p.ok = literal.ParseAt(lang, text, line, col)
		x.parsed[key] = p
	}
	return p.value, p.ok
}

// want, when set, says which calls are read: by function and line.
func newFragmentLiterals(frag *FragmentJSON, fr *Frag, want func(function *FunctionJSON, line int) bool) *fragmentLiterals {
	x := &fragmentLiterals{
		byLine: map[fileLine][]*callLiterals{}, byFunction: map[string][]*callLiterals{},
		calls: map[callKey]*callNames{}, parsed: map[literalKey]parsedLiteral{},
	}
	var wanted func(function, line int) bool
	if want != nil {
		wanted = func(function, line int) bool {
			return function >= 0 && function < len(frag.Functions) && want(&frag.Functions[function], line)
		}
	}
	anchors := fr.literalAnchors(frag, wanted)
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
	from *fragmentLiterals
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
func (x *fragmentLiterals) names(lang string, at fileLine, site *Site) *callNames {
	key := callKey{at: at}
	if site != nil {
		key = callKey{at, site.Caller, site.Col, site.EndCol, site.ColOK, true}
	}
	if n := x.calls[key]; n != nil {
		return n
	}
	n := &callNames{from: x, lang: lang, line: at.line, held: map[string]heldLiteral{}, near: map[string]heldLiteral{}}
	x.calls[key] = n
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
// of its function when they agree. changed reports a name that holds a
// literal somewhere, but maybe not here.
func (n *callNames) resolve(name string) (value any, ok, changed bool) {
	held, ok := n.held[name]
	if !ok {
		held, ok = n.near[name]
	}
	if !ok {
		return nil, false, false
	}
	if held.text == "" {
		return nil, false, true
	}
	value, ok = n.from.parse(n.lang, held.text, held.line, held.col)
	return value, ok, false
}

// locate is where text starts: the literal argument that is text, else the
// one place a literal argument holds it, of the call first. Text found in two
// places is in neither: the call's line, no column.
func (n *callNames) locate(text string) (line, col int) {
	for _, args := range [][]heldLiteral{n.args, n.nearArgs} {
		found := 0
		for _, b := range args {
			if b.text == text {
				return b.line, b.col
			}
			count := strings.Count(b.text, text)
			if count == 0 {
				continue
			}
			if found += count; found > 1 {
				break
			}
			before := b.text[:strings.Index(b.text, text)]
			if newline := strings.LastIndex(before, "\n"); newline >= 0 {
				line, col = b.line+strings.Count(before, "\n"), len(before)-newline
			} else {
				line, col = b.line, b.col+len(before)
			}
		}
		switch found {
		case 0:
		case 1:
			return line, col
		default:
			return n.line, 0
		}
	}
	return n.line, 0
}
