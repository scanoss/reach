// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// writeKind is how a statement writes a plain name.
type writeKind uint8

const (
	// writeDeclare gives the name of a scope a value: an assignment that
	// declares, a declaration, a parameter, a loop target, an import.
	writeDeclare writeKind = iota
	// writeAssign is `x = v` where a declaration is its own statement: it
	// writes the x in scope there.
	writeAssign
	// writePass passes the name's value to a call, alone or inside a
	// literal: the callee may change a list or a map.
	writePass
	// writeUse gives the value to other code some other way: a receiver, a
	// value stored elsewhere, an operand.
	writeUse
	// writeRebind is any other use that is no read known to leave the name
	// alone: it may give the name another value.
	writeRebind
	// writeRebindAll is one for every variable of that name (`global x`).
	writeRebindAll
)

// valueWrite is one write of a plain name.
type valueWrite struct {
	kind writeKind
	name string
	// node is what writes; the name holds the new value from end on.
	node       *sitter.Node
	start, end uint32
	// value is the literal assigned, nil when the value is anything else.
	value *sitter.Node
	// scope is where a declared name is visible; nil: the whole file.
	scope *sitter.Node
}

// maxValueText bounds a literal kept: a larger one is data, not configuration.
const maxValueText = 16 << 10

// bindingSyntax is how one grammar writes names and values. A language
// declares its own, in its own file; the collector names no grammar.
type bindingSyntax struct {
	name       string          // the node kind of a plain name
	values     map[string]bool // kept as written when assigned to a name
	containers map[string]bool // kept as written when passed as an argument
	// unwrap sees through what does not change a value: parentheses, a cast.
	unwrap func(*sitter.Node) *sitter.Node
	// reads holds, by node kind, what records the writes of such a node.
	reads map[string]func(c *writeCollector, n *sitter.Node)
	// patterns says where a node that binds names holds them: the field
	// with its inner pattern, or patternName, patternFirst, patternChildren.
	patterns map[string]string

	scopes map[string]bool // open a scope of names: a function, a class
	closed map[string]bool // scopes whose names an inner scope does not see
	// evalNames says code run from text can write a function's names too,
	// not only the file's.
	evalNames       bool
	scopeName       string   // the field of a scope's own name
	scopeParameters []string // the fields of a scope's parameters
	loops           map[string]bool
	// branches have children that may not run when the code before them
	// did: the arms of an `if`, the right operand of `and`.
	branches map[string]bool
	// interpolations are the children that make a string no literal.
	interpolations map[string]bool
	uses           *useSyntax

	arguments *argumentSyntax
}

// Where a pattern node holds the names it binds, when not in a field.
const (
	patternName     = "<name>"     // the node is the name
	patternFirst    = "<first>"    // its first child is the pattern
	patternChildren = "<children>" // each child is a pattern
)

// writeCollector lists the writes of a file's plain names in source order.
type writeCollector struct {
	src    []byte
	syntax *bindingSyntax
	writes []valueWrite
	// named are the nodes that name something, in source order.
	named []*sitter.Node
	// bound are where the names the writes declare or assign start.
	bound map[uint32]bool
	// feeds are the names read by the value a plain name is given.
	feeds []valueFeed
	// rebinds are where the file may rebind any name it has bound so far
	// (`from m import *`).
	rebinds []uint32
}

// collectValueWrites lists every write of a plain name under root.
func collectValueWrites(root *sitter.Node, src []byte, syntax *bindingSyntax) *writeCollector {
	c := &writeCollector{src: src, syntax: syntax, bound: map[uint32]bool{}}
	c.walk(root)
	c.collectUses()
	return c
}

func (c *writeCollector) walk(n *sitter.Node) {
	if c.syntax.scopes[n.Type()] {
		c.openScope(n)
	} else if read := c.syntax.reads[n.Type()]; read != nil {
		read(c, n)
	}
	c.noteName(n)
	for i := 0; i < int(n.NamedChildCount()); i++ {
		c.walk(n.NamedChild(i))
	}
}

// isName reports whether n is a plain name.
func (c *writeCollector) isName(n *sitter.Node) bool {
	return n != nil && n.Type() == c.syntax.name
}

// scopeOf is the innermost function or class around n; nil: none.
func (c *writeCollector) scopeOf(n *sitter.Node) *sitter.Node {
	for p := n.Parent(); p != nil; p = p.Parent() {
		if c.syntax.scopes[p.Type()] {
			return p
		}
	}
	return nil
}

// assign records an assignment of value to target, which declares its names
// in scope: a name or a pattern of names.
func (c *writeCollector) assign(target, value, scope *sitter.Node) {
	switch {
	case target == nil:
	case c.isName(target):
		c.assignName(writeDeclare, target, value, scope)
	default:
		c.declare(target, scope)
	}
}

// assignName records an assignment to a plain name, its literal value kept.
func (c *writeCollector) assignName(kind writeKind, name, value, scope *sitter.Node) {
	w := c.write(kind, name, name)
	w.scope = scope
	if value != nil {
		w.end = value.EndByte()
		w.value = c.literal(value)
	}
	c.writes = append(c.writes, w)
}

// declare records every name a binding pattern binds in scope, with no value.
func (c *writeCollector) declare(pattern, scope *sitter.Node) {
	for _, id := range c.patternNames(pattern) {
		w := c.write(writeDeclare, id, id)
		w.scope = scope
		c.writes = append(c.writes, w)
	}
}

// patternNames are the names a binding pattern binds: a parameter list, a
// destructuring pattern, a tuple target.
func (c *writeCollector) patternNames(n *sitter.Node) []*sitter.Node {
	if n == nil {
		return nil
	}
	switch where := c.syntax.patterns[n.Type()]; where {
	case "":
		return nil
	case patternName:
		return []*sitter.Node{n}
	case patternFirst:
		return c.patternNames(n.NamedChild(0))
	case patternChildren:
		var out []*sitter.Node
		for i := 0; i < int(n.NamedChildCount()); i++ {
			out = append(out, c.patternNames(n.NamedChild(i))...)
		}
		return out
	default:
		return c.patternNames(n.ChildByFieldName(where))
	}
}

// literal is value, behind any wrapper, when it is a literal to keep; else nil.
func (c *writeCollector) literal(value *sitter.Node) *sitter.Node {
	v := c.syntax.unwrap(value)
	if v == nil || !c.syntax.values[v.Type()] || v.EndByte()-v.StartByte() > maxValueText {
		return nil
	}
	for i := 0; i < int(v.NamedChildCount()); i++ {
		if c.syntax.interpolations[v.NamedChild(i).Type()] {
			return nil // a string built from names
		}
	}
	return v
}

// write is a write of the name at node name, made by node at.
func (c *writeCollector) write(kind writeKind, name, at *sitter.Node) valueWrite {
	c.bound[name.StartByte()] = true
	return valueWrite{kind: kind, name: name.Content(c.src), node: at, start: at.StartByte(), end: at.EndByte()}
}

// openScope records a function or class: its name in the scope around it
// and its parameters inside.
func (c *writeCollector) openScope(n *sitter.Node) {
	if name := n.ChildByFieldName(c.syntax.scopeName); c.isName(name) {
		c.declare(name, c.scopeOf(n))
	}
	for _, field := range c.syntax.scopeParameters {
		c.declare(n.ChildByFieldName(field), n)
	}
}

// declareLastName records the last plain name among n's children: the one
// an import binds.
func (c *writeCollector) declareLastName(n *sitter.Node) {
	var last *sitter.Node
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if child := n.NamedChild(i); c.isName(child) {
			last = child
		}
	}
	c.declare(last, c.scopeOf(n))
}
