// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// What the Node parser adds to ArgumentSources and ReturnSources under
// WithFlowReturns (flow_sources.go).

// nodeFlowFunctions are the node types whose body is a function of its own:
// the parser gives each one a declaration, closures included.
var nodeFlowFunctions = map[string]bool{
	"function_declaration": true, "function_expression": true, "function": true,
	"arrow_function": true, "method_definition": true,
	"generator_function_declaration": true, "generator_function": true,
}

// nodeFlowScope is one function's (or the module's) bindings.
type nodeFlowScope struct {
	outer    *nodeFlowScope
	params   map[string]int
	binds    map[string][]nodeFlowBind
	memo     map[string]*SourceNode
	building map[string]bool
}

// nodeFlowBind is a value bound to a local: key is set for `o.k = v` (a
// store) or a destructured name (`const { k } = v`, a read).
type nodeFlowBind struct {
	value *sitter.Node
	key   string
	store bool
	read  bool
}

type nodeFlowScopes struct {
	file   string
	src    []byte
	scopes map[[2]uint32]*nodeFlowScope
}

func (p *NodeParser) flowScopes() *nodeFlowScopes {
	src, file := p.values.src, p.values.filePath
	if p.flowCache == nil || p.flowCache.file != file || len(p.flowCache.src) != len(src) {
		p.flowCache = &nodeFlowScopes{file: file, src: src, scopes: map[[2]uint32]*nodeFlowScope{}}
	}
	return p.flowCache
}

// scopeOf is the scope n is written in: its innermost function, else the program.
func (c *nodeFlowScopes) scopeOf(n *sitter.Node) *nodeFlowScope {
	fn := n.Parent()
	for fn != nil && !nodeFlowFunctions[fn.Type()] && fn.Type() != "program" {
		fn = fn.Parent()
	}
	if fn == nil {
		return nil
	}
	return c.scope(fn)
}

func (c *nodeFlowScopes) scope(fn *sitter.Node) *nodeFlowScope {
	if s, ok := c.scopes[[2]uint32{fn.StartByte(), fn.EndByte()}]; ok {
		return s
	}
	s := &nodeFlowScope{params: map[string]int{}, binds: map[string][]nodeFlowBind{},
		memo: map[string]*SourceNode{}, building: map[string]bool{}}
	c.scopes[[2]uint32{fn.StartByte(), fn.EndByte()}] = s
	body := fn
	if fn.Type() != "program" {
		body = fn.ChildByFieldName("body")
		if params := fn.ChildByFieldName("parameters"); params != nil {
			for i, prm := range nodeParameters(params, c.src) {
				if prm.Name != "" {
					s.params[prm.Name] = i
				}
			}
		} else if prm := fn.ChildByFieldName("parameter"); prm != nil {
			s.params[prm.Content(c.src)] = 0
		}
		s.outer = c.scopeOf(fn)
	}
	if body != nil && (fn.Type() == "program" || body.Type() == "statement_block") {
		s.collect(body, c.src)
	}
	return s
}

// collect records the bindings written in body outside its nested functions.
func (s *nodeFlowScope) collect(body *sitter.Node, src []byte) {
	bind := func(target, value *sitter.Node) {
		if target == nil || value == nil {
			return
		}
		switch target.Type() {
		case "identifier":
			s.bind(target.Content(src), nodeFlowBind{value: value})
		case "member_expression", "subscript_expression":
			obj, key := nodeMemberParts(target, src)
			if obj != nil && obj.Type() == "identifier" {
				s.bind(obj.Content(src), nodeFlowBind{value: value, key: key, store: true})
			}
		case "object_pattern", "array_pattern":
			s.pattern(target, value, src)
		}
	}
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if nodeFlowFunctions[n.Type()] || n.Type() == "class_declaration" || n.Type() == "class" {
			return
		}
		switch n.Type() {
		case "variable_declarator":
			bind(n.ChildByFieldName("name"), n.ChildByFieldName("value"))
		case "assignment_expression":
			bind(n.ChildByFieldName("left"), n.ChildByFieldName("right"))
		case "augmented_assignment_expression":
			if op := n.ChildByFieldName("operator"); op != nil && op.Content(src) == "+=" {
				bind(n.ChildByFieldName("left"), n.ChildByFieldName("right"))
			}
		case "for_in_statement":
			left := n.ChildByFieldName("left")
			if left != nil && left.Type() != "identifier" && left.NamedChildCount() > 0 {
				left = left.NamedChild(0) // const x
			}
			bind(left, n.ChildByFieldName("right"))
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i))
		}
	}
	walk(body)
}

func (s *nodeFlowScope) bind(name string, b nodeFlowBind) {
	s.binds[name] = append(s.binds[name], b)
}

// pattern binds the names of a destructuring pattern: each one is what the
// value holds under its key (`{ text }`, `{ text: t }`), or the value's
// items (`[a, b]`).
func (s *nodeFlowScope) pattern(pattern, value *sitter.Node, src []byte) {
	add := func(name, key string) {
		s.bind(name, nodeFlowBind{value: value, key: key, read: key != ""})
	}
	for i := 0; i < int(pattern.NamedChildCount()); i++ {
		c := pattern.NamedChild(i)
		switch c.Type() {
		case "shorthand_property_identifier_pattern", "identifier":
			key := ""
			if pattern.Type() == "object_pattern" {
				key = c.Content(src)
			}
			add(c.Content(src), key)
		case "pair_pattern":
			k, v := c.ChildByFieldName("key"), c.ChildByFieldName("value")
			if k != nil && v != nil && v.Type() == "identifier" {
				add(v.Content(src), nodeKeyText(k, src))
			}
		case "object_assignment_pattern", "assignment_pattern":
			if l := c.ChildByFieldName("left"); l != nil && (l.Type() == "shorthand_property_identifier_pattern" || l.Type() == "identifier") {
				add(l.Content(src), l.Content(src))
			}
		}
	}
}

func (p *NodeParser) spendFlow() bool {
	if p.flowB == nil {
		p.flowB = &flowBuild{}
	}
	return p.flowB.spend()
}

// nodeTreeSources is the sources of an expression: those a value walk
// reads (nodeValueSource) and, under WithFlowReturns, the node only a flow
// reads.
func (p *NodeParser) nodeTreeSources(n *sitter.Node, depth int) []SourceNode {
	nodes := p.nodeValueSource(n, depth)
	if !p.flowReturns || n == nil || p.values == nil {
		return nodes
	}
	if extra := p.nodeFlowExtra(n, nodes, depth); extra != nil && flowInteresting(extra) {
		nodes = append(nodes[:len(nodes):len(nodes)], *extra)
	}
	return nodes
}

// nodeFlowExtra is the node only a flow reads that n adds to its value
// sources nodes.
func (p *NodeParser) nodeFlowExtra(n *sitter.Node, nodes []SourceNode, depth int) *SourceNode {
	n = unwrapNodeValue(n)
	if n == nil {
		return nil
	}
	switch {
	case n.Type() == "identifier" || n.Type() == nodeShorthandProperty:
		if len(nodes) == 1 && (nodes[0].Type == "PARAMETER" || nodes[0].Type == "VARIABLE" && len(nodes[0].SourceNodes) > 0) {
			return nil
		}
		return p.nodeFlowLocal(n)
	case len(nodes) > 0:
		return nil
	}
	return p.nodeFlowNode(n, depth)
}

// nodeFlowNode is the node only a flow reads of expression n; nil for a
// shape no flow follows.
func (p *NodeParser) nodeFlowNode(n *sitter.Node, depth int) *SourceNode {
	n = unwrapNodeValue(n)
	if n == nil || !p.spendFlow() {
		return nil
	}
	src := p.values.src
	switch n.Type() {
	case "await_expression", "type_assertion":
		if n.NamedChildCount() == 0 {
			return nil
		}
		inner := n.NamedChild(int(n.NamedChildCount()) - 1)
		if n.Type() == "type_assertion" {
			return &SourceNode{Type: sourceNodeOperation, SourceNodes: p.nodeTreeSources(inner, depth)}
		}
		return &SourceNode{Type: sourceNodeAwait, SourceNodes: p.nodeTreeSources(inner, depth)}
	case "identifier", nodeShorthandProperty:
		return p.nodeFlowLocal(n)
	case nodeMemberExpression, nodeSubscriptExpression:
		obj, key := nodeMemberParts(n, src)
		if key == "*" {
			key = ""
		}
		if obj == nil {
			return nil
		}
		inner := p.nodeTreeSources(obj, depth)
		if len(inner) == 0 {
			return nil
		}
		return &SourceNode{Type: sourceNodeMember, Name: key, SourceNodes: inner}
	case nodeCallExpression, nodeNewExpression:
		return p.nodeFlowCall(n, nil, depth)
	case nodeTemplateNode, "array":
		out := &SourceNode{Type: sourceNodeOperation}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			if c.Type() == "template_substitution" || c.Type() == nodeSpreadElement {
				if c.NamedChildCount() == 0 {
					continue
				}
				c = c.NamedChild(0)
			} else if n.Type() == nodeTemplateNode || c.Type() == goNodeComment {
				continue
			}
			out.SourceNodes = append(out.SourceNodes, oneFlowNode(p.nodeTreeSources(c, depth)))
		}
		return out
	case "object":
		out := &SourceNode{Type: sourceNodeOperation, DeclaredType: "dict"}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			c := n.NamedChild(i)
			var key string
			var value []SourceNode
			switch c.Type() {
			case "pair":
				key, value = nodeKeyText(c.ChildByFieldName("key"), src), p.nodeTreeSources(c.ChildByFieldName("value"), depth)
			case nodeShorthandProperty:
				key, value = c.Content(src), p.nodeTreeSources(c, depth)
			case nodeSpreadElement:
				if c.NamedChildCount() > 0 {
					value = p.nodeTreeSources(c.NamedChild(0), depth)
				}
			}
			if len(value) > 0 {
				out.SourceNodes = append(out.SourceNodes, SourceNode{Type: "FIELD", Name: key, SourceNodes: value})
			}
		}
		return out
	case "binary_expression":
		if op := n.ChildByFieldName("operator"); op != nil {
			switch op.Content(src) {
			case "+", "||", "??":
				return &SourceNode{Type: sourceNodeOperation, SourceNodes: []SourceNode{
					oneFlowNode(p.nodeTreeSources(n.ChildByFieldName("left"), depth)), oneFlowNode(p.nodeTreeSources(n.ChildByFieldName("right"), depth)),
				}}
			}
		}
	case "ternary_expression":
		return &SourceNode{Type: sourceNodeOperation, SourceNodes: []SourceNode{
			oneFlowNode(p.nodeTreeSources(n.ChildByFieldName("consequence"), depth)), oneFlowNode(p.nodeTreeSources(n.ChildByFieldName("alternative"), depth)),
		}}
	}
	return nil
}

// nodeFlowCall is the CALL of call n, or, given the CALL_RESULT a value walk
// reads of it, that node with what a flow reads added: its receiver and its
// start column. A CALL also carries its arguments in order.
func (p *NodeParser) nodeFlowCall(n *sitter.Node, resolved *SourceNode, depth int) *SourceNode {
	fn := n.ChildByFieldName("function")
	if n.Type() == nodeNewExpression {
		fn = n.ChildByFieldName("constructor")
	}
	if fn == nil {
		return resolved
	}
	src := p.values.src
	out := resolved
	if out == nil {
		out = &SourceNode{Type: sourceNodeCall, Name: strings.TrimSuffix(fn.Content(src), "?.")}
		if n.Type() == nodeNewExpression {
			out.Name = strings.TrimPrefix(out.Name, "new ")
		}
		if text := n.Content(src); len(text) <= flowTextMax {
			out.Value = text
		}
	}
	line, col := int(n.StartPoint().Row)+1, int(n.StartPoint().Column)+1
	if out.Location == nil {
		out.Location = &SourceLocation{Line: line}
	}
	loc := *out.Location
	loc.Column = col
	out.Location = &loc
	if fn.Type() == nodeMemberExpression {
		if r := p.nodeTreeSources(fn.ChildByFieldName("object"), depth); len(r) > 0 {
			out.SourceNodes = append(out.SourceNodes, SourceNode{Type: sourceNodeReceiver, SourceNodes: r})
		}
	}
	if resolved == nil {
		for _, arg := range nodeArgumentNodes(n) {
			if arg.Type() == nodeSpreadElement && arg.NamedChildCount() > 0 {
				arg = arg.NamedChild(0)
			}
			out.SourceNodes = append(out.SourceNodes, oneFlowNode(p.nodeTreeSources(arg, depth+1)))
		}
	}
	return out
}

// nodeFlowReceiver is the RECEIVER of method call n, nil when it holds
// only literals.
func (p *NodeParser) nodeFlowReceiver(call *sitter.Node) *SourceNode {
	fn := call.ChildByFieldName("function")
	if fn == nil || fn.Type() != nodeMemberExpression {
		return nil
	}
	r := &SourceNode{Type: sourceNodeReceiver, SourceNodes: p.nodeTreeSources(fn.ChildByFieldName("object"), 0)}
	if !flowInteresting(r) {
		return nil
	}
	return r
}

// nodeFlowReturn adds to what a value walk reads of returned expression
// expr (source, when it reads one) the node only a flow reads.
func (p *NodeParser) nodeFlowReturn(expr *sitter.Node, source *SourceNode) []SourceNode {
	p.flowB = &flowBuild{}
	var out []SourceNode
	if source != nil {
		if source.Type == sourceNodeCallResult {
			source = p.nodeFlowCall(unwrapNodeValue(expr), source, 0)
		}
		out = append(out, *source)
	}
	var extra *SourceNode
	switch {
	case source == nil:
		extra = p.nodeFlowNode(expr, 0)
	case source.Type == sourceNodeVariable:
		extra = p.nodeFlowLocal(unwrapNodeValue(expr))
	}
	if extra != nil && flowInteresting(extra) {
		out = append(out, *extra)
	}
	return out
}

// nodeFlowLocal is the LOCAL of the name n: a parameter or local of this
// function, else of the functions it is nested in, with every value bound
// to it.
func (p *NodeParser) nodeFlowLocal(n *sitter.Node) *SourceNode {
	name := n.Content(p.values.src)
	if name == "undefined" {
		return nil
	}
	at := p.flowScopes().scopeOf(n)
	for ; at != nil; at = at.outer {
		if i, ok := at.params[name]; ok {
			return &SourceNode{Type: sourceNodeLocal, Name: name, SourceNodes: []SourceNode{{Type: "PARAMETER", Name: name, ParameterIndex: i}}}
		}
		if len(at.binds[name]) > 0 {
			break
		}
	}
	if at == nil {
		return &SourceNode{Type: sourceNodeLocal, Name: name}
	}
	if m, ok := at.memo[name]; ok {
		return m
	}
	if p.flowB == nil {
		p.flowB = &flowBuild{}
	}
	b := p.flowB
	if at.building[name] {
		b.cyclic = true
		return &SourceNode{Type: sourceNodeLocal, Name: name}
	}
	at.building[name] = true
	outer := b.cyclic
	b.cyclic = false
	v := &SourceNode{Type: sourceNodeLocal, Name: name}
	for _, bind := range at.binds[name] {
		t := flowNodes(p.nodeTreeSources(bind.value, 0))
		if len(t) == 0 {
			continue
		}
		switch {
		case bind.store:
			v.SourceNodes = append(v.SourceNodes, SourceNode{Type: sourceNodeOperation, DeclaredType: "dict", SourceNodes: []SourceNode{{Type: "FIELD", Name: bind.key, SourceNodes: t}}})
		case bind.read:
			v.SourceNodes = append(v.SourceNodes, SourceNode{Type: sourceNodeMember, Name: bind.key, SourceNodes: t})
		default:
			v.SourceNodes = append(v.SourceNodes, t...)
		}
	}
	delete(at.building, name)
	if !b.cyclic {
		at.memo[name] = v
	}
	b.cyclic = b.cyclic || outer
	return v
}

// nodeMemberParts splits `o.k` / `o["k"]` into o and the key ("*" when the
// key is computed).
func nodeMemberParts(n *sitter.Node, src []byte) (*sitter.Node, string) {
	if n.Type() == "member_expression" {
		key := "*"
		if p := n.ChildByFieldName("property"); p != nil {
			key = p.Content(src)
		}
		return n.ChildByFieldName("object"), key
	}
	return n.ChildByFieldName("object"), nodeKeyText(n.ChildByFieldName("index"), src)
}

// nodeKeyText is a property key written as a name or a plain string, else "*".
func nodeKeyText(n *sitter.Node, src []byte) string {
	if n == nil {
		return "*"
	}
	switch n.Type() {
	case "property_identifier":
		return n.Content(src)
	case "string":
		t := n.Content(src)
		if len(t) >= 2 && (t[0] == '"' || t[0] == '\'') && t[len(t)-1] == t[0] && !strings.ContainsAny(t[1:len(t)-1], "\"'\\") {
			return t[1 : len(t)-1]
		}
	}
	return "*"
}
