// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// reassign records `left = right` where a declaration is its own statement.
func (c *writeCollector) reassign(left, right *sitter.Node) {
	if c.isName(left) {
		c.assignName(writeAssign, left, right, nil)
		return
	}
	c.mutate(left)
}

// alias records value given to another name, when it is a plain name: from
// then on either name can change what both hold.
func (c *writeCollector) alias(value *sitter.Node) {
	if name := c.syntax.unwrap(value); c.isName(name) {
		c.writes = append(c.writes, c.write(writeMutate, name, name))
	}
}

// mutate records a write into target: a name, or a part of a name's value.
func (c *writeCollector) mutate(target *sitter.Node) {
	if target == nil {
		return
	}
	root := c.valueRoot(target)
	if root == nil && c.isName(target) {
		root = target
	}
	if root != nil {
		c.writes = append(c.writes, c.write(writeMutate, root, target))
	}
}

// methodCall records call when its method changes the name it is called on
// (`x.append(v)`). It reports whether it does.
func (c *writeCollector) methodCall(call, object, method *sitter.Node) bool {
	if !c.isName(object) || method == nil || !c.syntax.mutators[method.Content(c.src)] {
		return false
	}
	c.writes = append(c.writes, c.write(writeMutate, object, call))
	return true
}

// valueRoot is the plain name a member or subscript expression starts at
// (`x` of `x.a[b]`); nil for anything else, a plain name included.
func (c *writeCollector) valueRoot(n *sitter.Node) *sitter.Node {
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
