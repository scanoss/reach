// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// Kinds of a ValueBinding that is no assignment.
const (
	// ValueMutated is a write into the value, or a reassignment that
	// declares nothing: `x[k] = v`, `x.append(v)`, `x += v`, `x = v` of an
	// outer variable where a declaration is its own statement.
	ValueMutated = "mutated"
	// ValueOuter declares that a scope writes an outer scope's name (`global x`).
	ValueOuter = "outer"
	// ValueScope is a function or class body, with no name: FuncStart and
	// FuncEnd are its lines. It places a call among the writes of a name.
	ValueScope = "scope"
	// valueAssigned is an assignment that may declare nothing, until
	// settleAssignments reads it.
	valueAssigned = "assigned"
)

// bindingScope is where a write is: its function and the blocks around it.
type bindingScope struct {
	funcStart, funcEnd, blockEnd, loopStart, loopEnd int
}

// scopeAround is the scope of the code that holds n: up to the innermost
// function or class, the innermost branch and the outermost loop.
func (c *bindingCollector) scopeAround(n *sitter.Node) bindingScope {
	var sc bindingScope
	for p := n.Parent(); p != nil; p = p.Parent() {
		kind := p.Type()
		start, end := int(p.StartPoint().Row)+1, int(p.EndPoint().Row)+1
		if c.syntax.scopes[kind] {
			sc.funcStart, sc.funcEnd = start, end
			break
		}
		// A loop is a branch too: its body may not run.
		if (c.syntax.branches[kind] || c.syntax.loops[kind]) && sc.blockEnd == 0 {
			sc.blockEnd = end
		}
		if c.syntax.loops[kind] {
			sc.loopStart, sc.loopEnd = start, end
		}
	}
	return sc
}

// binding is a write of the given kind at node at, in scope sc.
func (sc bindingScope) binding(kind string, at *sitter.Node) ValueBinding {
	line, col := nodePosition(at)
	return ValueBinding{
		Kind: kind, Line: line, Col: col,
		FuncStart: sc.funcStart, FuncEnd: sc.funcEnd, BlockEnd: sc.blockEnd, LoopStart: sc.loopStart, LoopEnd: sc.loopEnd,
	}
}

// openScope records a function or class: its name in the scope around it,
// the scope itself, and its parameters inside.
func (c *bindingCollector) openScope(n *sitter.Node) {
	if name := n.ChildByFieldName(c.syntax.scopeName); c.isName(name) {
		b := c.scopeAround(n).binding("", name) // the name belongs to the scope around n
		b.Name = name.Content(c.src)
		c.out = append(c.out, b)
	}
	start, end := int(n.StartPoint().Row)+1, int(n.EndPoint().Row)+1
	c.out = append(c.out, ValueBinding{Kind: ValueScope, Line: start, FuncStart: start, FuncEnd: end})
	for _, field := range c.syntax.scopeParameters {
		c.declare(n.ChildByFieldName(field))
	}
}

// declareLastName records the last plain name among n's children: the one
// an import binds.
func (c *bindingCollector) declareLastName(n *sitter.Node) {
	var last *sitter.Node
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if child := n.NamedChild(i); c.isName(child) {
			last = child
		}
	}
	if last != nil {
		c.add(last, "", last)
	}
}

// reassign records `left = right` where a declaration is its own statement:
// which name it writes is settled once the whole file is read.
func (c *bindingCollector) reassign(left, right *sitter.Node) {
	if c.isName(left) {
		c.assignName(left, right, valueAssigned)
		return
	}
	c.assign(left, nil)
}

// mutate records a write into target: a name, or a part of a name's value.
func (c *bindingCollector) mutate(target *sitter.Node) {
	if target == nil {
		return
	}
	if root := c.valueRoot(target); root != nil {
		c.add(root, ValueMutated, target)
	} else if c.isName(target) {
		c.add(target, ValueMutated, target)
	}
}

// methodCall records call when its method changes the name it is called on
// (`x.append(v)`). It reports whether it does.
func (c *bindingCollector) methodCall(call, object, method *sitter.Node) bool {
	if !c.isName(object) || method == nil || !c.syntax.mutators[method.Content(c.src)] {
		return false
	}
	c.add(object, ValueMutated, call)
	return true
}

// valueRoot is the plain name a member or subscript expression starts at
// (`x` of `x.a[b]`); nil for anything else, a plain name included.
func (c *bindingCollector) valueRoot(n *sitter.Node) *sitter.Node {
	for depth := 0; n != nil; depth++ {
		if c.isName(n) {
			if depth == 0 {
				return nil
			}
			return n
		}
		field, ok := c.syntax.members[n.Type()]
		if !ok {
			return nil
		}
		n = n.ChildByFieldName(field)
	}
	return nil
}

// settleAssignments reads a valueAssigned `x = v` as an assignment of the x
// its own function declares, else as a write of an outer variable.
func settleAssignments(all []ValueBinding) []ValueBinding {
	type declaration struct {
		name       string
		start, end int
	}
	declared := map[declaration]bool{}
	for i := range all {
		if b := &all[i]; b.Kind == "" {
			declared[declaration{b.Name, b.FuncStart, b.FuncEnd}] = true
		}
	}
	for i := range all {
		b := &all[i]
		if b.Kind != valueAssigned {
			continue
		}
		if declared[declaration{b.Name, b.FuncStart, b.FuncEnd}] {
			b.Kind = ""
			continue
		}
		b.Kind = ValueMutated
		b.Text = ""
	}
	return all
}
