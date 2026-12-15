// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/internal/literalcore"
)

// maxHeldNames bounds the names one argument carries the literals of.
const maxHeldNames = 64

// maxHeldDepth is how many names deep a literal's own names are followed.
const maxHeldDepth = 4

// WithArgumentLiterals makes a parser that supports it give each call
// argument that is a literal with parts, or reads a name holding a literal,
// a LITERAL source node: the argument read as a value, names resolved.
// Off by default.
func WithArgumentLiterals(on bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.argumentLiterals = on
	}
}

// argumentSyntax is how one grammar writes calls and reads names.
type argumentSyntax struct {
	calls    map[string]bool // call nodes
	language string          // the reader of its literals (internal/literalcore)
	unpacked map[string]bool // arguments that unpack a list or a map into the call
	// arguments are the argument nodes of a call.
	arguments func(call *sitter.Node) []*sitter.Node
	// argumentValue is the value an argument node passes; nil: the node itself.
	argumentValue func(*sitter.Node) *sitter.Node
}

// callAt places a call in its file.
type callAt struct{ line, startCol, endCol int }

// attachLiteralArguments appends a LITERAL node to every argument of the
// calls of functions that is a list or map literal or reads a name holding a
// literal at the call: the literal as written, where it starts, and under it
// the literal each name holds. dynamic marks a file whose names resolve to nothing.
func attachLiteralArguments(root *sitter.Node, src []byte, syntax *bindingSyntax, functions []FunctionDecl, dynamic bool) {
	r := newHeldNames(collectValueWrites(root, src, syntax), dynamic)
	calls := map[callAt][]*sitter.Node{}
	collectCallArguments(root, syntax.arguments, calls)
	for i := range functions {
		for j := range functions[i].Calls {
			call := &functions[i].Calls[j]
			args := calls[callAt{call.Line, call.StartCol, call.EndCol}]
			if len(args) == 0 || len(args) != len(call.ArgumentSources) {
				continue
			}
			for k, arg := range args {
				if node := r.argument(arg); node != nil {
					call.ArgumentSources[k] = append(slices.Clip(call.ArgumentSources[k]), *node)
				}
			}
		}
	}
}

// collectCallArguments lists the argument nodes of every call under n.
func collectCallArguments(n *sitter.Node, syntax *argumentSyntax, out map[callAt][]*sitter.Node) {
	if syntax.calls[n.Type()] {
		at := callAt{int(n.StartPoint().Row) + 1, int(n.StartPoint().Column) + 1, int(n.EndPoint().Column) + 1}
		if _, seen := out[at]; !seen {
			out[at] = syntax.arguments(n)
		}
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		collectCallArguments(n.NamedChild(i), syntax, out)
	}
}

// argument is the LITERAL node of one call argument: its text and what it
// reads as, the names in it replaced by the literals they hold at the call.
// nil for an argument that is no list, map or call, reads no name holding a
// literal and is a scalar any reader of the text reads the same.
func (r *heldNames) argument(arg *sitter.Node) *SourceNode {
	syntax := r.c.syntax.arguments
	if syntax.argumentValue != nil {
		arg = syntax.argumentValue(arg)
	}
	if arg == nil || arg.EndByte()-arg.StartByte() > maxValueText {
		return nil
	}
	text := arg.Content(r.c.src)
	read := arg
	if syntax.unpacked[arg.Type()] && arg.NamedChildCount() == 1 {
		read = arg.NamedChild(0) // `**options` reads as what it unpacks
	}
	read = r.c.syntax.unwrap(read)
	value, ok := literalcore.ReadNode(syntax.language, read, r.c.src)
	if !ok {
		return nil
	}
	held := r.held(arg)
	if len(held) == 0 && !structured(value) {
		if plain, same := literalcore.Scalar(text); same && plain == value {
			return nil
		}
		if literalcore.Text(value) != "" {
			return nil // an expression: its text says as much
		}
	}
	encoded, err := literalcore.Encode(r.resolved(value, read.Content(r.c.src), held))
	if err != nil {
		return nil
	}
	node := &SourceNode{Type: sourceNodeLiteral, Value: text, Location: literalLocation(read), Literal: encoded}
	if len(held) > 0 && held[0].value != nil && held[0].name == read.Content(r.c.src) {
		// The argument is one name: a reader may know it by the literal it holds.
		node.SourceNodes = []SourceNode{{Type: sourceNodeLiteral, Name: held[0].name, Value: held[0].value.Content(r.c.src), Location: literalLocation(held[0].value)}}
	}
	return node
}

// structured reports a value with parts: a list, a map or a call.
func structured(v any) bool {
	switch v.(type) {
	case literalcore.List, literalcore.Map, literalcore.Call:
		return true
	}
	return false
}

// resolved is value with each name replaced by the literal it holds. A name
// whose value is not known stays an expression, and a list that holds one
// reads as its text: its elements are not known to be those.
func (r *heldNames) resolved(value any, text string, held []heldName) any {
	values := make(map[string]any, len(held))
	changed := map[literalcore.Expr]bool{}
	for _, h := range held {
		if h.value == nil {
			changed[literalcore.Expr(h.name)] = true
			values[h.name] = literalcore.Expr(h.name)
		} else if v, ok := literalcore.ReadNode(r.c.syntax.arguments.language, h.value, r.c.src); ok {
			values[h.name] = v
		}
	}
	value = literalcore.Resolve(value, func(name string) (any, bool) {
		v, ok := values[name]
		return v, ok
	})
	if len(changed) > 0 {
		value = unsettled(value, text, changed)
	}
	return value
}

// unsettled is v with each list that holds a changed name, or a list that
// does, read as the expression text.
func unsettled(v any, text string, changed map[literalcore.Expr]bool) any {
	var entries []literalcore.Entry
	switch x := v.(type) {
	case literalcore.List:
		entries = x
	case literalcore.Map:
		entries = x
	default:
		return v
	}
	_, isList := v.(literalcore.List)
	for i := range entries {
		e := &entries[i]
		e.Value = unsettled(e.Value, e.Text, changed)
		if name, isExpr := e.Value.(literalcore.Expr); isList && isExpr && text != "" && (changed[name] || e.Text != "") {
			changed[literalcore.Expr(text)] = true
			return literalcore.Expr(text)
		}
	}
	return v
}

// literalLocation is where a literal starts, as a LITERAL node places it.
func literalLocation(n *sitter.Node) *SourceLocation {
	return &SourceLocation{Line: int(n.StartPoint().Row) + 1, Column: int(n.StartPoint().Column) + 1}
}

// heldRead is something that reads names: an argument, or a literal a
// name of the argument holds.
type heldRead struct {
	node *sitter.Node
	// until is how long a name it reads must keep its value: up to the end
	// of the call that reads it.
	until uint32
}

// heldName is a name read under an argument and the literal it holds
// there; no value: it holds one elsewhere in the file but maybe not here.
type heldName struct {
	name  string
	value *sitter.Node
}

// held are the names read under arg that hold a literal, the names those
// literals read included, each resolved where it is read. A name that holds
// two literals in two of those places has no value.
func (r *heldNames) held(arg *sitter.Node) []heldName {
	var out []heldName
	seen := map[string]*valueWrite{}
	place := map[string]int{}
	call := arg // the call the argument is passed to
	for call.Parent() != nil && !r.c.syntax.arguments.calls[call.Type()] {
		call = call.Parent()
	}
	reads := []heldRead{{node: arg, until: call.EndByte()}}
	for depth := 0; depth <= maxHeldDepth && len(reads) > 0; depth++ {
		var next []heldRead
		for _, read := range reads {
			for _, name := range r.namesIn(read.node) {
				w, holds := r.resolveUntil(name, read.node, arg, read.until)
				if was, again := seen[name]; again {
					if at, placed := place[name]; placed && was != w {
						out[at].value = nil
					}
					continue
				}
				seen[name] = w
				if !holds || len(out) >= maxHeldNames {
					continue
				}
				place[name] = len(out)
				if w == nil {
					out = append(out, heldName{name: name}) // not known here
					continue
				}
				out = append(out, heldName{name: name, value: w.value})
				until := call.EndByte()
				if !sameOptionalNode(r.c.scopeOf(w.value), r.c.scopeOf(arg)) {
					until = ^uint32(0) // read from another function: at any time
				}
				next = append(next, heldRead{node: w.value, until: until})
			}
		}
		reads = next
	}
	return out
}

// namesIn are the distinct plain names read under n.
func (r *heldNames) namesIn(n *sitter.Node) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(*sitter.Node)
	walk = func(n *sitter.Node) {
		if r.c.syntax.uses.names[n.Type()] {
			if name := n.Content(r.c.src); !seen[name] {
				seen[name] = true
				out = append(out, name)
			}
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i))
		}
	}
	walk(n)
	return out
}
