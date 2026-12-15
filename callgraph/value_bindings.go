// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// ValueBinding is one assignment of a plain name that its file also assigns
// a string, list or map literal: Text holds the value when it is such a
// literal. A list or map literal written as a call's argument is recorded
// with no name, which places its entries in the file.
type ValueBinding struct {
	Name string
	// Line and Col are where the literal starts, else where the name is.
	Line, Col int
	Text      string
}

// maxValueBindingText bounds a recorded value: a larger one is data, not configuration.
const maxValueBindingText = 16 << 10

// WithValueBindings makes a parser that supports it record each file's
// value bindings, for a reader that resolves a name passed to a call to the
// literal it holds. Off by default.
func WithValueBindings(on bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.valueBindings = on
	}
}

// bindingSyntax is how one grammar writes names and values. A language
// declares its own, in its own file; the collector names no grammar.
type bindingSyntax struct {
	name       string          // the node kind of a plain name
	values     map[string]bool // kept as written when assigned to a name
	containers map[string]bool // kept as written when passed as an argument
	wrappers   map[string]bool // read as their first child: a cast, parentheses
	// reads holds, by node kind, what records the writes of such a node.
	reads map[string]func(c *bindingCollector, n *sitter.Node)
	// patterns says where a node that binds names holds them: the field
	// with its inner pattern, or patternName, patternFirst, patternChildren.
	patterns map[string]string
}

// Where a pattern node holds the names it binds, when not in a field.
const (
	patternName     = "<name>"     // the node is the name
	patternFirst    = "<first>"    // its first child is the pattern
	patternChildren = "<children>" // each child is a pattern
)

// bindingCollector lists a file's value bindings in source order.
type bindingCollector struct {
	src    []byte
	syntax *bindingSyntax
	out    []ValueBinding
}

// collectValueBindings lists the writes of the names the file assigns a
// literal, and the list and map literals written as call arguments.
func collectValueBindings(root *sitter.Node, src []byte, syntax *bindingSyntax) []ValueBinding {
	c := &bindingCollector{src: src, syntax: syntax}
	c.walk(root)
	return keepLiteralNames(c.out)
}

func (c *bindingCollector) walk(n *sitter.Node) {
	c.visit(n)
	for i := 0; i < int(n.NamedChildCount()); i++ {
		c.walk(n.NamedChild(i))
	}
}

func (c *bindingCollector) visit(n *sitter.Node) {
	if read := c.syntax.reads[n.Type()]; read != nil {
		read(c, n)
	}
}

// isName reports whether n is a plain name.
func (c *bindingCollector) isName(n *sitter.Node) bool {
	return n != nil && n.Type() == c.syntax.name
}

// assign records an assignment of value to target: a name or a pattern of names.
func (c *bindingCollector) assign(target, value *sitter.Node) {
	if target == nil {
		return
	}
	if c.isName(target) {
		c.assignName(target, value)
		return
	}
	c.declare(target)
}

// assignName records an assignment to a plain name; a literal value is kept
// as written, and the binding placed where it starts.
func (c *bindingCollector) assignName(name, value *sitter.Node) {
	b := c.binding(name, name)
	if lit := c.literal(value); lit != nil {
		b.Text = lit.Content(c.src)
		b.Line, b.Col = nodePosition(lit)
	}
	c.out = append(c.out, b)
}

// declare records every name a binding pattern binds, with no value.
func (c *bindingCollector) declare(pattern *sitter.Node) {
	for _, id := range c.patternNames(pattern) {
		c.out = append(c.out, c.binding(id, id))
	}
}

// patternNames are the names a binding pattern binds: a parameter list, a
// destructuring pattern, a tuple target.
func (c *bindingCollector) patternNames(n *sitter.Node) []*sitter.Node {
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

// argumentLiteral records arg when it is a list or map literal passed to a call.
func (c *bindingCollector) argumentLiteral(arg *sitter.Node) {
	lit := c.literal(arg)
	if lit == nil || !c.syntax.containers[lit.Type()] {
		return
	}
	b := c.binding(nil, arg)
	b.Text = lit.Content(c.src)
	b.Line, b.Col = nodePosition(lit)
	c.out = append(c.out, b)
}

// literal is value, behind any wrapper, when it is a literal to keep; else nil.
func (c *bindingCollector) literal(value *sitter.Node) *sitter.Node {
	if value == nil {
		return nil
	}
	v := value
	for c.syntax.wrappers[v.Type()] && v.NamedChildCount() > 0 {
		v = v.NamedChild(0)
	}
	if !c.syntax.values[v.Type()] || v.EndByte()-v.StartByte() > maxValueBindingText {
		return nil
	}
	return v
}

// binding is a write at node at of the name at node name (nil: no name).
func (c *bindingCollector) binding(name, at *sitter.Node) ValueBinding {
	b := ValueBinding{}
	b.Line, b.Col = nodePosition(at)
	if name != nil {
		b.Name = name.Content(c.src)
	}
	return b
}

func nodePosition(n *sitter.Node) (line, col int) {
	return int(n.StartPoint().Row) + 1, int(n.StartPoint().Column) + 1
}

// keepLiteralNames keeps the assignments of the names some assignment gives
// a literal, and the unnamed literals.
func keepLiteralNames(all []ValueBinding) []ValueBinding {
	literal := map[string]bool{}
	for i := range all {
		if all[i].Name != "" && all[i].Text != "" {
			literal[all[i].Name] = true
		}
	}
	out := all[:0]
	for _, b := range all {
		if literal[b.Name] || (b.Name == "" && b.Text != "") {
			out = append(out, b)
		}
	}
	return out
}
