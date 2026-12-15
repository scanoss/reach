// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"

	"github.com/scanoss/reach/internal/literalcore"
)

// callLiterals are the arguments of one call the graph read as values
// (callgraph.WithArgumentLiterals), by their text.
type callLiterals struct {
	col, endCol int
	byText      map[string]json.RawMessage
	// parts are the lists, maps, calls and names written inside the
	// arguments, by their text; read from byText on first use.
	parts map[string]any
}

// part is the value written as text inside an argument of the call.
func (c *callLiterals) part(text string) (any, bool) {
	if c.parts == nil {
		c.parts = map[string]any{}
		for _, raw := range c.byText {
			if v, err := literalcore.Decode(raw); err == nil {
				c.addParts(v, 0)
			}
		}
	}
	v, ok := c.parts[text]
	return v, ok
}

func (c *callLiterals) addParts(v any, depth int) {
	var entries []literalcore.Entry
	switch x := v.(type) {
	case literalcore.List:
		entries = x
	case literalcore.Map:
		entries = x
	case literalcore.Call:
		entries = append(append(entries, x.Args...), x.Kwargs...)
	}
	if depth > maxPartDepth {
		return
	}
	for i := range entries {
		e := &entries[i]
		text := e.Text
		if call, isCall := e.Value.(literalcore.Call); isCall {
			text = call.Text
		}
		if _, taken := c.parts[text]; text != "" && !taken && !e.Spread {
			c.parts[text] = e.Value
		}
		c.addParts(e.Value, depth+1)
	}
}

// maxPartDepth bounds how deep inside an argument a part is looked for.
const maxPartDepth = 8

type fileLine struct {
	file string
	line int
}

// fragmentLiterals indexes the calls of a fragment that carry LITERAL nodes
// by place and by the function they are in.
type fragmentLiterals struct {
	byLine     map[fileLine][]*callLiterals
	byFunction map[string][]*callLiterals // by function key
}

func newFragmentLiterals(frag *FragmentJSON, fr *Frag) *fragmentLiterals {
	x := &fragmentLiterals{byLine: map[fileLine][]*callLiterals{}, byFunction: map[string][]*callLiterals{}}
	anchors := fr.callAnchors(frag)
	for i := range anchors {
		a := &anchors[i]
		if a.Function < 0 || a.Function >= len(frag.Functions) {
			continue
		}
		var call *callLiterals
		for _, slot := range a.ArgumentSources {
			for j := range slot {
				if slot[j].Type != srcLiteral || len(slot[j].Literal) == 0 {
					continue
				}
				if call == nil {
					call = &callLiterals{col: a.StartCol, endCol: a.EndCol, byText: map[string]json.RawMessage{}}
				}
				call.byText[strings.TrimSpace(slot[j].Value)] = slot[j].Literal
				for _, held := range slot[j].SourceNodes { // the argument is a name: also by what it holds
					if _, taken := call.byText[strings.TrimSpace(held.Value)]; !taken && held.Type == srcLiteral {
						call.byText[strings.TrimSpace(held.Value)] = slot[j].Literal
					}
				}
			}
		}
		if call != nil {
			function := &frag.Functions[a.Function]
			at := fileLine{function.FilePath, a.Line}
			x.byLine[at] = append(x.byLine[at], call)
			x.byFunction[function.Key] = append(x.byFunction[function.Key], call)
		}
	}
	return x
}

// callArguments gives the value of an argument written at one call, or at
// another call of its function a card bound a variable at (`with`).
type callArguments struct {
	own, others []*callLiterals
}

// arguments are the calls at one line of a file; site, when known, tells
// which of them the call is and which function it is in.
func (x *fragmentLiterals) arguments(at fileLine, site *Site) *callArguments {
	c := &callArguments{own: pickCalls(x.byLine[at], site)}
	if site != nil {
		for _, other := range x.byFunction[site.Caller] {
			if !slices.Contains(c.own, other) {
				c.others = append(c.others, other)
			}
		}
	}
	return c
}

// value is what the argument written as text reads as: at the call, else at
// the other calls of the function when they all read it the same.
func (c *callArguments) value(text string) (any, bool) {
	for _, calls := range [][]*callLiterals{c.own, c.others} {
		var found json.RawMessage
		for _, call := range calls {
			switch raw, ok := call.byText[text]; {
			case !ok:
			case found != nil && !bytes.Equal(found, raw):
				return nil, false
			default:
				found = raw
			}
		}
		if found != nil {
			v, err := literalcore.Decode(found)
			return v, err == nil
		}
	}
	for _, call := range c.own {
		if v, ok := call.part(text); ok {
			return v, true
		}
	}
	return nil, false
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
