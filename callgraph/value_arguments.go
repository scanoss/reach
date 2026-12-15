// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// maxHeldNames bounds the names one argument carries the literals of.
const maxHeldNames = 64

// maxHeldDepth is how many names deep a literal's own names are followed.
const maxHeldDepth = 4

// WithValueBindings makes a parser that supports it give each call argument
// that is a list or map literal, or reads a name holding a literal, a
// LITERAL source node, for a reader of what the call is configured with.
// Off by default.
func WithValueBindings(on bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.valueBindings = on
	}
}

// argumentSyntax is how one grammar writes calls and reads names.
type argumentSyntax struct {
	calls         map[string]bool // call nodes, their arguments under the field "arguments"
	argumentLists map[string]bool // the kinds of an argument list
	nameUses      map[string]bool // nodes that read a plain name
	skipped       map[string]bool // children of an argument list that pass nothing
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
					call.ArgumentSources[k] = append(slicesClip(call.ArgumentSources[k]), *node)
				}
			}
		}
	}
}

// slicesClip is s with no spare capacity: an append to it never writes
// memory another call's sources share.
func slicesClip(s []SourceNode) []SourceNode { return s[:len(s):len(s)] }

// collectCallArguments lists the argument nodes of every call under n.
func collectCallArguments(n *sitter.Node, syntax *argumentSyntax, out map[callAt][]*sitter.Node) {
	if list := n.ChildByFieldName("arguments"); syntax.calls[n.Type()] && list != nil && syntax.argumentLists[list.Type()] {
		at := callAt{int(n.StartPoint().Row) + 1, int(n.StartPoint().Column) + 1, int(n.EndPoint().Column) + 1}
		if _, seen := out[at]; !seen {
			var args []*sitter.Node
			for i := 0; i < int(list.NamedChildCount()); i++ {
				if arg := list.NamedChild(i); !syntax.skipped[arg.Type()] {
					args = append(args, arg)
				}
			}
			out[at] = args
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
	node.Location = nodeLocation(at)
	node.SourceNodes = r.held(arg)
	if node.Value == "" && len(node.SourceNodes) == 0 {
		return nil
	}
	return &node
}

func nodeLocation(n *sitter.Node) *SourceLocation {
	return &SourceLocation{Line: int(n.StartPoint().Row) + 1, Column: int(n.StartPoint().Column) + 1}
}

// held is one LITERAL node per name read under arg that holds a literal
// there, the names those literals read included. A name that holds a
// literal elsewhere in the file but maybe not here has a node with no value.
func (r *heldNames) held(arg *sitter.Node) []SourceNode {
	var out []SourceNode
	seen := map[string]bool{}
	reads := []*sitter.Node{arg}
	for depth := 0; depth <= maxHeldDepth && len(reads) > 0; depth++ {
		var next []*sitter.Node
		for _, read := range reads {
			for _, name := range r.namesIn(read) {
				if seen[name] || len(out) >= maxHeldNames {
					continue
				}
				seen[name] = true
				switch w, holds := r.resolve(name, arg); {
				case w != nil:
					out = append(out, SourceNode{Type: sourceNodeLiteral, Name: name, Value: w.value.Content(r.c.src), Location: nodeLocation(w.value)})
					next = append(next, w.value)
				case holds:
					out = append(out, SourceNode{Type: sourceNodeLiteral, Name: name}) // not known here
				}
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
		if r.c.syntax.arguments.nameUses[n.Type()] {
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
