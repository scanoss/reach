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

// lineSpan is the first and last line of a function or class body; the zero
// span is a module's top-level code.
type lineSpan struct{ start, end int }

func (s lineSpan) holds(line int) bool { return s.start <= line && line <= s.end }

// callAt places a call in its file.
type callAt struct{ line, startCol, endCol int }

// attachLiteralArguments gives each call of functions a LITERAL node on
// every argument that is a list or map literal or that reads a name holding
// a literal at the call: the literal as written, where it starts, and the
// literal each name in it holds.
func attachLiteralArguments(root *sitter.Node, src []byte, syntax *bindingSyntax, functions []FunctionDecl) {
	c := &bindingCollector{src: src, syntax: syntax}
	c.walk(root)
	r := &heldNames{c: c, bindings: settleAssignments(keepLiteralNames(c.out))}
	calls := map[callAt][]*sitter.Node{}
	collectCallArguments(root, syntax, calls)
	for i := range functions {
		for j := range functions[i].Calls {
			call := &functions[i].Calls[j]
			args := calls[callAt{call.Line, call.StartCol, call.EndCol}]
			if len(args) == 0 || len(args) != len(call.ArgumentSources) {
				continue
			}
			caller := r.callerAt(call.Line)
			for k, arg := range args {
				if node := r.argument(arg, call.Line, caller); node != nil {
					call.ArgumentSources[k] = append(call.ArgumentSources[k][:len(call.ArgumentSources[k]):len(call.ArgumentSources[k])], *node)
				}
			}
		}
	}
}

// collectCallArguments lists the argument nodes of every call under n.
func collectCallArguments(n *sitter.Node, syntax *bindingSyntax, out map[callAt][]*sitter.Node) {
	if syntax.calls[n.Type()] {
		if list := n.ChildByFieldName("arguments"); list != nil && syntax.argumentLists[list.Type()] {
			var args []*sitter.Node
			for i := 0; i < int(list.NamedChildCount()); i++ {
				if arg := list.NamedChild(i); arg.Type() != "comment" {
					args = append(args, arg)
				}
			}
			at := callAt{int(n.StartPoint().Row) + 1, int(n.StartPoint().Column) + 1, int(n.EndPoint().Column) + 1}
			if _, seen := out[at]; !seen {
				out[at] = args
			}
		}
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		collectCallArguments(n.NamedChild(i), syntax, out)
	}
}

// heldNames resolves the names read at a call to the literals they hold.
type heldNames struct {
	c        *bindingCollector
	bindings []ValueBinding
}

// argument is the LITERAL node of one argument of a call at line; nil when
// the argument is no container literal and reads no name that holds one.
func (r *heldNames) argument(arg *sitter.Node, line int, caller lineSpan) *SourceNode {
	if value := r.c.syntax.argumentValue; value != nil {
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
	l, col := nodePosition(at)
	node.Location = &SourceLocation{Line: l, Column: col}
	node.SourceNodes = r.held(r.c.namesIn(arg), line, caller)
	if node.Value == "" && len(node.SourceNodes) == 0 {
		return nil
	}
	return &node
}

// held is one LITERAL node per name that holds a literal at the call, the
// names those literals read included.
func (r *heldNames) held(names []string, line int, caller lineSpan) []SourceNode {
	var out []SourceNode
	seen := map[string]bool{}
	for depth := 0; depth <= maxHeldDepth && len(names) > 0; depth++ {
		var next []string
		for _, name := range names {
			if seen[name] || len(out) >= maxHeldNames {
				continue
			}
			seen[name] = true
			b := r.resolve(name, line, caller)
			if b == nil {
				continue
			}
			out = append(out, SourceNode{Type: sourceNodeLiteral, Name: name, Value: b.Text, Location: &SourceLocation{Line: b.Line, Column: b.Col}})
			next = append(next, b.names...)
		}
		names = next
	}
	return out
}

// namesIn are the distinct plain names read under n.
func (c *bindingCollector) namesIn(n *sitter.Node) []string {
	var out []string
	seen := map[string]bool{}
	var walk func(*sitter.Node)
	walk = func(n *sitter.Node) {
		if c.syntax.nameUses[n.Type()] {
			if name := n.Content(c.src); !seen[name] {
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

func (r *heldNames) callerAt(line int) lineSpan {
	var caller lineSpan
	for i := range r.bindings {
		b := &r.bindings[i]
		if scope := (lineSpan{b.FuncStart, b.FuncEnd}); b.Kind == ValueScope && scope.holds(line) && scope.start >= caller.start {
			caller = scope
		}
	}
	return caller
}

// resolve is the assignment whose literal name holds at the call; nil when
// something else may have written the name by then.
func (r *heldNames) resolve(name string, line int, caller lineSpan) *ValueBinding {
	assigned, scope := r.assignments(name, line)
	if len(assigned) == 0 {
		return nil
	}
	written, ok := r.otherWrites(name, scope)
	if !ok {
		return nil
	}
	var held *ValueBinding
	if scope == caller {
		held = lastAssignment(assigned, written, scope, line)
	} else {
		held = onlyAssignment(assigned, written, scope, line)
	}
	if held == nil || held.Text == "" {
		return nil
	}
	return held
}

func (r *heldNames) assignments(name string, line int) ([]*ValueBinding, lineSpan) {
	var out []*ValueBinding
	scope := lineSpan{start: -1}
	for i := range r.bindings {
		b := &r.bindings[i]
		if b.Name != name || b.Kind != "" {
			continue
		}
		if b.FuncStart != 0 && !(lineSpan{b.FuncStart, b.FuncEnd}).holds(line) {
			continue
		}
		if b.FuncStart > scope.start {
			scope = lineSpan{b.FuncStart, b.FuncEnd}
			out = nil
		}
		if b.FuncStart == scope.start {
			out = append(out, b)
		}
	}
	return out, scope
}

func (r *heldNames) otherWrites(name string, scope lineSpan) (out []*ValueBinding, ok bool) {
	for i := range r.bindings {
		b := &r.bindings[i]
		if b.Name != name || b.Kind == "" || b.Kind == ValueScope {
			continue
		}
		if b.Kind == ValueOuter && scope.start == 0 {
			return nil, false
		}
		if scope.start == 0 || scope.holds(b.Line) {
			out = append(out, b)
		}
	}
	return out, true
}

func loopsAround(b *ValueBinding, line int) bool {
	return b.LoopStart != 0 && b.LoopStart <= line && line <= b.LoopEnd
}

func lastAssignment(assigned, written []*ValueBinding, scope lineSpan, line int) *ValueBinding {
	var last *ValueBinding
	for _, b := range assigned {
		if b.Line <= line && (last == nil || b.Line >= last.Line) {
			last = b
		}
		if b.Line > line && loopsAround(b, line) {
			return nil
		}
	}
	if last == nil {
		return nil
	}
	if last.BlockEnd != 0 && line > last.BlockEnd {
		return nil
	}
	for _, w := range written {
		switch {
		case w.FuncStart != scope.start:
			return nil
		case w.Line >= last.Line && w.Line <= line:
			return nil
		case loopsAround(w, line):
			return nil
		}
	}
	return last
}

func onlyAssignment(assigned, written []*ValueBinding, scope lineSpan, line int) *ValueBinding {
	if len(assigned) != 1 || len(written) > 0 {
		return nil
	}
	only := assigned[0]
	if only.BlockEnd != 0 {
		return nil
	}
	if only.Line > line && scope.start != 0 {
		return nil
	}
	return only
}
