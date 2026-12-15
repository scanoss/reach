// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// useSyntax is how one grammar uses a name without giving it another value.
// Every use it does not describe counts as one that may: a pattern, a loop
// target, `del`.
type useSyntax struct {
	names         map[string]bool // nodes that read a plain name
	argumentLists map[string]bool // where a call is given its arguments
	wrappers      map[string]bool // read through: parentheses, a cast
	entries       map[string]bool // parts of a list or map literal, or of an argument
	// bindings holds, by node kind, the fields of the name and of the value
	// of a node that gives a plain name a value.
	bindings map[string][2]string
	outer    map[string]bool // statements that name variables of outer scopes
	// unordered run their parts in another order than they are written in
	// (a comprehension): a use in one counts wherever the name is read.
	unordered map[string]bool
	patterns  map[string]bool // names a pattern writes, besides plain names
	// named reports whether a name node under parent names a variable.
	named func(n, parent *sitter.Node) bool
	// reads reports whether parent only reads the value of its child.
	reads func(parent, child *sitter.Node, src []byte) bool
	// flows holds, by node kind, the fields through which a node hands the
	// value of a child on without writing the name (none: any child).
	flows map[string][]string
	// immutable reports a literal no code can change: a string.
	immutable func(value *sitter.Node) bool
}

// valueFeed is a name read by the value a plain name is given (`y = [x]`):
// what happens to target's value from then on happens to name's.
type valueFeed struct {
	name   string
	node   *sitter.Node // the read
	target *sitter.Node // the name given the value
}

// noteName keeps n when it is a name, for collectUses.
func (c *writeCollector) noteName(n *sitter.Node) {
	if u := c.syntax.uses; u != nil && (u.names[n.Type()] || u.patterns[n.Type()]) {
		c.named = append(c.named, n)
	}
}

// collectUses records every use of a name that is no write already recorded
// and no read known to leave the value alone. Only names that hold a
// literal, and the names their values are given to, are followed: nothing
// is resolved through the others.
func (c *writeCollector) collectUses() {
	followed, fresh := map[string]bool{}, map[string]bool{}
	for i := range c.writes {
		if c.writes[i].value != nil {
			followed[c.writes[i].name], fresh[c.writes[i].name] = true, true
		}
	}
	for fed := 0; len(fresh) > 0; {
		for _, n := range c.named {
			if fresh[string(c.src[n.StartByte():n.EndByte()])] && !c.bound[n.StartByte()] {
				c.use(n)
			}
		}
		fresh = map[string]bool{}
		for ; fed < len(c.feeds); fed++ {
			if target := c.feeds[fed].target.Content(c.src); !followed[target] {
				followed[target], fresh[target] = true, true
			}
		}
	}
}

func (c *writeCollector) use(n *sitter.Node) {
	u := c.syntax.uses
	child, parent := n, n.Parent()
	if parent == nil || !u.named(n, parent) {
		return
	}
	for ; parent != nil; child, parent = parent, parent.Parent() {
		kind := parent.Type()
		switch {
		case u.wrappers[kind], u.entries[kind], c.syntax.containers[kind]:
			continue
		case u.outer[kind]:
			c.writes = append(c.writes, c.useOf(writeRebindAll, n))
		case u.argumentLists[kind]:
			c.writes = append(c.writes, c.useOf(writePass, n))
		case u.reads(parent, child, c.src):
		default:
			fields, binds := u.bindings[kind]
			target := parent.ChildByFieldName(fields[0])
			switch {
			case binds && c.isName(target) && sameOptionalNode(parent.ChildByFieldName(fields[1]), child):
				c.feeds = append(c.feeds, valueFeed{name: n.Content(c.src), node: n, target: target})
			case u.flowsThrough(parent, child):
				c.writes = append(c.writes, c.useOf(writeUse, n))
			default:
				c.writes = append(c.writes, c.useOf(c.rebindKind(parent), n))
			}
		}
		return
	}
}

// flowsThrough reports whether parent hands the value of child on.
func (u *useSyntax) flowsThrough(parent, child *sitter.Node) bool {
	fields, listed := u.flows[parent.Type()]
	if !listed || len(fields) == 0 {
		return listed
	}
	for _, field := range fields {
		if sameOptionalNode(parent.ChildByFieldName(field), child) {
			return true
		}
	}
	return false
}

// rebindKind is writeRebind, or writeRebindAll for a use at or under an
// unordered node.
func (c *writeCollector) rebindKind(n *sitter.Node) writeKind {
	for ; n != nil && !c.syntax.scopes[n.Type()]; n = n.Parent() {
		if c.syntax.uses.unordered[n.Type()] {
			return writeRebindAll
		}
	}
	return writeRebind
}

func (c *writeCollector) useOf(kind writeKind, n *sitter.Node) valueWrite {
	return valueWrite{kind: kind, name: n.Content(c.src), node: n, start: n.StartByte(), end: n.EndByte()}
}
