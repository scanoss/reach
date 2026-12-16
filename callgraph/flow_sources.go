// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

// Under WithFlowReturns the Python and Node parsers extend ArgumentSources
// and ReturnSources with the nodes a cross-file card flow follows. A value
// walk reads none of them: each is of a kind below, and a value walk skips
// a node of these kinds, and all under it, as if it were absent.
//
//   - CALL: a call no value walk resolves (Name the callee as written,
//     Value its text, Location its start); children are its RECEIVER, its
//     positional arguments in order and, for a closure, what it returns
//     (Flow.ReturnValue).
//   - RECEIVER: the value a method is called on (one child). In JavaScript
//     and TypeScript also the last source of a method call's first argument.
//   - OPERATION: a value built by an operator from its children:
//     concatenation, an f-string or template, a list, a ternary; with
//     DeclaredType "dict", a dict whose children are FIELD nodes, each a
//     value stored under Name. Without children it holds the place of an
//     argument the parser does not trace.
//   - MEMBER: a read of key Name ("" for an attribute) off its child.
//   - AWAIT: the awaited value (one child).
//   - LOCAL: a local; its children are every value bound to it.
//   - FLOW: a value node (CALL_RESULT, VARIABLE, PARAMETER) as the parser
//     wrote it, its one child, where only a flow may read it.
//
// A CALL_RESULT the parser resolves also gets its RECEIVER and its start
// column. A Python function's returns are all of these kinds: a value walk
// reads none of them, as before.

// Kinds of source node only a cross-file flow reads.
const (
	sourceNodeCall      = "CALL"
	sourceNodeReceiver  = "RECEIVER"
	sourceNodeOperation = "OPERATION"
	sourceNodeMember    = "MEMBER"
	sourceNodeAwait     = "AWAIT"
	sourceNodeLocal     = "LOCAL"
	sourceNodeFlow      = "FLOW"
	// sourceNodeLiteral is a literal an argument holds (WithArgumentLiterals).
	sourceNodeLiteral = "LITERAL"
)

// FlowOnly reports whether a source node of kind t is one only a cross-file
// flow reads: a value walk skips it as if it were absent.
func FlowOnly(t string) bool {
	switch t {
	case sourceNodeCall, sourceNodeReceiver, sourceNodeOperation, sourceNodeMember, sourceNodeAwait, sourceNodeLocal, sourceNodeFlow, sourceNodeLiteral:
		return true
	}
	return false
}

// ValueSources is nodes without the nodes only a flow reads, nodes itself
// when it has none. Their children are left as they are.
func ValueSources(nodes []SourceNode) []SourceNode {
	for i := range nodes {
		if FlowOnly(nodes[i].Type) {
			out := make([]SourceNode, 0, len(nodes)-1)
			for j := range nodes {
				if !FlowOnly(nodes[j].Type) {
					out = append(out, nodes[j])
				}
			}
			if len(out) == 0 {
				return nil
			}
			return out
		}
	}
	return nodes
}

// flowTreeMaxNodes caps the flow nodes of one argument or return.
const flowTreeMaxNodes = 4000

// flowBuild is the flow nodes of one argument or return built so far, and
// whether one read a local still being built, whose node is then not kept
// for later reads.
type flowBuild struct {
	nodes  int
	cyclic bool
}

func (b *flowBuild) spend() bool {
	b.nodes++
	return b.nodes <= flowTreeMaxNodes
}

// flowInteresting reports whether a node holds anything but literals: a
// flow follows no literal.
func flowInteresting(n *SourceNode) bool {
	if n == nil {
		return false
	}
	switch n.Type {
	case "VALUE":
		return false
	case "PARAMETER", "VARIABLE", "CALL_RESULT", sourceNodeCall, sourceNodeLocal:
		return true
	}
	for i := range n.SourceNodes {
		if flowInteresting(&n.SourceNodes[i]) {
			return true
		}
	}
	return false
}

// flowNodes keeps the nodes of nodes a flow follows.
func flowNodes(nodes []SourceNode) []SourceNode {
	out := nodes[:0:0]
	for i := range nodes {
		if flowInteresting(&nodes[i]) {
			out = append(out, nodes[i])
		}
	}
	return out
}

// flowReturn is a returned value as no value walk reads it: a value node
// under a FLOW node, a flow node as it is; a literal is dropped.
func flowReturn(n SourceNode) (SourceNode, bool) {
	switch {
	case FlowOnly(n.Type):
	case n.Type == "CALL_RESULT" || n.Type == "VARIABLE" || n.Type == "PARAMETER":
		n = SourceNode{Type: sourceNodeFlow, SourceNodes: []SourceNode{n}}
	default:
		return n, false
	}
	return n, flowInteresting(&n)
}
