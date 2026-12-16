// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"

	sitter "github.com/smacker/go-tree-sitter"
)

// maxHeldNames bounds the names one argument carries the literals of.
const maxHeldNames = 64

// maxFileLiteralText bounds the literal text one file attaches to its
// calls: a generated or data file must not swell the graph.
const maxFileLiteralText = 4 << 20

// maxHeldDepth is how many names deep a literal's own names are followed.
const maxHeldDepth = 4

// WithArgumentLiterals makes a parser that supports it give each call argument
// that is a list or map literal, or reads a name holding a literal, a
// LITERAL source node, for a reader of what the call is configured with.
// Off by default.
func WithArgumentLiterals(on bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.argumentLiterals = on
	}
}

// argumentSyntax is how one grammar writes calls and reads names.
type argumentSyntax struct {
	calls map[string]bool // call nodes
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
	attached := 0
	for i := range functions {
		for j := range functions[i].Calls {
			call := &functions[i].Calls[j]
			args := calls[callAt{call.Line, call.StartCol, call.EndCol}]
			if len(args) == 0 || len(args) != len(call.ArgumentSources) {
				continue
			}
			for k, arg := range args {
				if attached > maxFileLiteralText {
					return // past the cap a call gets no literal, never a cut one
				}
				if node := r.argument(arg); node != nil {
					call.ArgumentSources[k] = append(slices.Clip(call.ArgumentSources[k]), *node)
					attached += literalText(node)
				}
			}
		}
	}
}

// literalText is the size of the text a LITERAL node carries.
func literalText(n *SourceNode) int {
	size := len(n.Value)
	for i := range n.SourceNodes {
		size += literalText(&n.SourceNodes[i])
	}
	return size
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

// argument is the LITERAL node of one call argument; nil when it is no list
// or map literal and reads no name that holds a literal.
func (r *heldNames) argument(arg *sitter.Node) *SourceNode {
	if value := r.c.syntax.arguments.argumentValue; value != nil {
		arg = value(arg)
	}
	if arg == nil {
		return nil
	}
	node := SourceNode{Type: sourceNodeLiteral}
	at := arg
	if lit := r.c.literal(arg); lit != nil && r.c.syntax.containers[lit.Type()] {
		node.Value, at = lit.Content(r.c.src), lit
	}
	node.Location = literalLocation(at)
	node.SourceNodes = r.held(arg)
	if node.Value == "" && len(node.SourceNodes) == 0 {
		return nil
	}
	return &node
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

// held is one LITERAL node per name read under arg that holds a literal
// there, the names those literals read included, each resolved where it is
// read. A name that holds a literal elsewhere in the file but maybe not
// here, or two literals in two of those places, has a node with no value.
func (r *heldNames) held(arg *sitter.Node) []SourceNode {
	var out []SourceNode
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
						out[at] = SourceNode{Type: sourceNodeLiteral, Name: name}
					}
					continue
				}
				seen[name] = w
				if !holds || len(out) >= maxHeldNames {
					continue
				}
				place[name] = len(out)
				if w == nil {
					out = append(out, SourceNode{Type: sourceNodeLiteral, Name: name}) // not known here
					continue
				}
				out = append(out, SourceNode{Type: sourceNodeLiteral, Name: name, Value: w.value.Content(r.c.src), Location: literalLocation(w.value)})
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
		if r.c.syntax.uses.names[n.Type()] && r.c.syntax.uses.named(n, n.Parent()) {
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
