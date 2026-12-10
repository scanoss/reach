// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"sort"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// What the Python parser adds to ArgumentSources and ReturnSources under
// WithFlowReturns (flow_sources.go).

// pyFlowScope is one function's (or the module's) bindings, for the LOCAL
// nodes of the calls and returns written in it.
type pyFlowScope struct {
	params map[string]int
	// binds are the values bound to each local: `x = v`, `x += v`, `for x in v`;
	// a dict node stands for `x["k"] = v`.
	binds map[string][]pyFlowBind
	// closures are the bodies of the functions defined in this one, by name.
	closures map[string]*sitter.Node
	memo     map[string]*SourceNode
	building map[string]bool
}

type pyFlowBind struct {
	value *sitter.Node
	key   string // set for `x[key] = value`
	store bool
}

// pyFlowScopes caches the scopes of one file, by the start byte of their node.
type pyFlowScopes struct {
	file   string
	src    []byte
	scopes map[[2]uint32]*pyFlowScope
	// root is the file's tree and outer its outermost function definitions
	// in source order, set on the first scopeOf.
	root  *sitter.Node
	outer []*sitter.Node
	// returning are the closures whose returns are being read.
	returning map[[2]uint32]bool
}

// flowScopes is the parser's scope cache for the file src is.
func (p *PythonParser) flowScopes(src []byte, file string) *pyFlowScopes {
	if p.flowCache == nil || p.flowCache.file != file || len(p.flowCache.src) != len(src) {
		p.flowCache = &pyFlowScopes{file: file, src: src, scopes: map[[2]uint32]*pyFlowScope{}, returning: map[[2]uint32]bool{}}
	}
	return p.flowCache
}

// scopeOf is the scope n is written in: its outermost function, else the
// module. The call graph keys the calls of a nested function under the one
// it is written in, and gives it no parameters of its own.
func (c *pyFlowScopes) scopeOf(n *sitter.Node) *pyFlowScope {
	if c.root == nil {
		c.root = n
		for p := n.Parent(); p != nil; p = p.Parent() {
			c.root = p
		}
		c.outer = pyOuterDefinitions(c.root, c.outer[:0])
	}
	start, end := n.StartByte(), n.EndByte()
	i := sort.Search(len(c.outer), func(i int) bool { return c.outer[i].StartByte() > start }) - 1
	if i >= 0 && c.outer[i].EndByte() >= end && !c.outer[i].Equal(n) {
		return c.scope(c.outer[i])
	}
	if c.root.Type() != "module" || c.root.Equal(n) {
		return nil
	}
	return c.scope(c.root)
}

// pyOuterDefinitions appends the function definitions under n that no other
// one holds.
func pyOuterDefinitions(n *sitter.Node, out []*sitter.Node) []*sitter.Node {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		child := n.NamedChild(i)
		if child.Type() == "function_definition" {
			out = append(out, child)
		} else {
			out = pyOuterDefinitions(child, out)
		}
	}
	return out
}

func (c *pyFlowScopes) scope(def *sitter.Node) *pyFlowScope {
	if s, ok := c.scopes[[2]uint32{def.StartByte(), def.EndByte()}]; ok {
		return s
	}
	s := &pyFlowScope{params: map[string]int{}, binds: map[string][]pyFlowBind{},
		closures: map[string]*sitter.Node{}, memo: map[string]*SourceNode{}, building: map[string]bool{}}
	c.scopes[[2]uint32{def.StartByte(), def.EndByte()}] = s
	body := def
	if def.Type() == "function_definition" {
		body = def.ChildByFieldName("body")
		params := parsePythonParameters(def.ChildByFieldName("parameters"), c.src)
		if pyFlowIsMethod(def, c.src) && len(params) > 0 {
			params = params[1:]
		}
		for i, prm := range params {
			if prm.Name != "" {
				s.params[prm.Name] = i
			}
		}
	}
	if body != nil {
		s.collect(body, c.src, def.Type() == "module")
	}
	return s
}

// pyFlowIsMethod: def is a method that takes self or cls first.
func pyFlowIsMethod(def *sitter.Node, src []byte) bool {
	at := def.Parent()
	static := false
	if at != nil && at.Type() == "decorated_definition" {
		for i := 0; i < int(at.NamedChildCount()); i++ {
			if d := at.NamedChild(i); d.Type() == "decorator" && strings.TrimSpace(strings.TrimPrefix(d.Content(src), "@")) == "staticmethod" {
				static = true
			}
		}
		at = at.Parent()
	}
	return !static && at != nil && at.Type() == "block" && at.Parent() != nil && at.Parent().Type() == "class_definition"
}

// collect records the bindings written in body, those of the functions
// nested in it included (a closure's own reads fall back to them); the
// module's skips the functions and classes it defines.
func (s *pyFlowScope) collect(body *sitter.Node, src []byte, module bool) {
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		switch n.Type() {
		case "function_definition":
			if module {
				return
			}
			if name, b := n.ChildByFieldName("name"), n.ChildByFieldName("body"); name != nil && b != nil {
				s.closures[name.Content(src)] = b
			}
		case "class_definition", "decorated_definition":
			if module {
				return
			}
		case "assignment":
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if left != nil && right != nil {
				switch left.Type() {
				case "identifier":
					s.bind(left.Content(src), pyFlowBind{value: right})
				case "subscript":
					if obj := left.ChildByFieldName("value"); obj != nil && obj.Type() == "identifier" {
						key := pythonDictKey(left.ChildByFieldName("subscript"), src)
						s.bind(obj.Content(src), pyFlowBind{value: right, key: key, store: true})
					}
				}
			}
		case "augmented_assignment":
			left, right, op := n.ChildByFieldName("left"), n.ChildByFieldName("right"), n.ChildByFieldName("operator")
			if left != nil && right != nil && op != nil && op.Type() == "+=" && left.Type() == "identifier" {
				s.bind(left.Content(src), pyFlowBind{value: right})
			}
		case "for_statement":
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if left != nil && right != nil && left.Type() == "identifier" {
				s.bind(left.Content(src), pyFlowBind{value: right})
			}
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i))
		}
	}
	for i := 0; i < int(body.NamedChildCount()); i++ {
		walk(body.NamedChild(i))
	}
}

func (s *pyFlowScope) bind(name string, b pyFlowBind) {
	s.binds[name] = append(s.binds[name], b)
}

// pyFlowCtx is what the builder reads a node in: the call's bindings.
type pyFlowCtx struct {
	src      []byte
	filePath string
	analysis *FileAnalysis
	bindings pythonBindings
	fw       *pythonFileWalk
}

// pythonTreeSources is the sources of an argument: those a value walk
// reads (pythonArgumentSourceFor) and, under WithFlowReturns, the nodes
// only a flow reads.
func (p *PythonParser) pythonTreeSources(arg *sitter.Node, c *pyFlowCtx, depth int) []SourceNode {
	nodes := p.pythonArgumentSourceFor(arg, c.src, c.filePath, c.analysis, c.bindings, c.fw, depth)
	if !p.flowReturns || arg == nil {
		return nodes
	}
	if extra := p.pythonFlowExtra(arg, nodes, c, depth); extra != nil {
		nodes = append(nodes[:len(nodes):len(nodes)], *extra)
	}
	return nodes
}

// pythonFlowExtra is the node only a flow reads that n adds to its value
// sources nodes: the place of n a value walk does not keep.
func (p *PythonParser) pythonFlowExtra(n *sitter.Node, nodes []SourceNode, c *pyFlowCtx, depth int) *SourceNode {
	if n.Symbol() == pythonSyms.keywordArgument {
		if n = n.ChildByFieldName("value"); n == nil {
			return nil
		}
	}
	switch {
	case n.Type() == "identifier":
		if len(nodes) == 1 && (nodes[0].Type == "PARAMETER" || nodes[0].Type == "VARIABLE" && len(nodes[0].SourceNodes) > 0 && !p.pythonFlowRebound(n, c)) {
			return nil
		}
		return p.pythonFlowLocal(n, c)
	case n.Type() == "string" && pyFlowHasInterpolation(n):
		// An f-string reads as the literal it is written as, and flows its parts.
	case len(nodes) > 0:
		return nil
	}
	return p.pythonFlowNode(n, c, depth)
}

// pythonFlowRebound reports whether the local n names is bound more than once.
func (p *PythonParser) pythonFlowRebound(n *sitter.Node, c *pyFlowCtx) bool {
	s := p.flowScopes(c.src, c.filePath).scopeOf(n)
	return s != nil && len(s.binds[n.Content(c.src)]) > 1
}

func (p *PythonParser) spendFlow() bool {
	if p.flowB == nil {
		p.flowB = &flowBuild{}
	}
	return p.flowB.spend()
}

// pythonFlowNode is the node only a flow reads of expression n; nil for a
// shape no flow follows.
func (p *PythonParser) pythonFlowNode(n *sitter.Node, c *pyFlowCtx, depth int) *SourceNode {
	if n == nil || !p.spendFlow() {
		return nil
	}
	src := c.src
	switch n.Type() {
	case "parenthesized_expression", "await":
		if n.NamedChildCount() != 1 {
			return nil
		}
		kind := sourceNodeOperation
		if n.Type() == "await" {
			kind = sourceNodeAwait
		}
		return &SourceNode{Type: kind, SourceNodes: p.pythonTreeSources(n.NamedChild(0), c, depth)}
	case "identifier":
		return p.pythonFlowLocal(n, c)
	case "attribute":
		return p.pythonFlowMember("", n.ChildByFieldName("object"), c, depth)
	case "subscript":
		key := pythonDictKey(n.ChildByFieldName("subscript"), src)
		if key == "*" {
			key = ""
		}
		return p.pythonFlowMember(key, n.ChildByFieldName("value"), c, depth)
	case "call":
		return p.pythonFlowCall(n, nil, c, depth)
	case "list", "tuple", "set", "concatenated_string", "expression_list":
		return p.pythonFlowParts(n, c, depth, func(c *sitter.Node) *sitter.Node { return c })
	case "string":
		return p.pythonFlowParts(n, c, depth, func(c *sitter.Node) *sitter.Node {
			if c.Type() == "interpolation" && c.NamedChildCount() > 0 {
				return c.NamedChild(0)
			}
			return nil
		})
	case "dictionary":
		out := &SourceNode{Type: sourceNodeOperation, DeclaredType: "dict"}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			e := n.NamedChild(i)
			var key string
			var value *sitter.Node
			switch e.Type() {
			case "pair":
				key, value = pythonDictKey(e.ChildByFieldName("key"), src), e.ChildByFieldName("value")
			case "dictionary_splat":
				if e.NamedChildCount() > 0 {
					value = e.NamedChild(0)
				}
			}
			if value == nil {
				continue
			}
			if v := p.pythonTreeSources(value, c, depth); len(v) > 0 {
				out.SourceNodes = append(out.SourceNodes, SourceNode{Type: "FIELD", Name: key, SourceNodes: v})
			}
		}
		return out
	case "binary_operator":
		if op := n.ChildByFieldName("operator"); op != nil && (op.Type() == "+" || op.Type() == "%") {
			return &SourceNode{Type: sourceNodeOperation, SourceNodes: []SourceNode{
				p.pythonFlowItem(n.ChildByFieldName("left"), c, depth), p.pythonFlowItem(n.ChildByFieldName("right"), c, depth),
			}}
		}
	}
	return nil
}

// pythonFlowItem is n as one node, its place held when nothing traces it.
func (p *PythonParser) pythonFlowItem(n *sitter.Node, c *pyFlowCtx, depth int) SourceNode {
	if n == nil {
		return SourceNode{Type: sourceNodeOperation}
	}
	return oneFlowNode(p.pythonTreeSources(n, c, depth))
}

// oneFlowNode is nodes as one node.
func oneFlowNode(nodes []SourceNode) SourceNode {
	if len(nodes) == 1 {
		return nodes[0]
	}
	return SourceNode{Type: sourceNodeOperation, SourceNodes: nodes}
}

func (p *PythonParser) pythonFlowParts(n *sitter.Node, c *pyFlowCtx, depth int, part func(*sitter.Node) *sitter.Node) *SourceNode {
	out := &SourceNode{Type: sourceNodeOperation}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		e := n.NamedChild(i)
		if e.Type() == pythonNodeComment {
			continue
		}
		if e.Type() == "list_splat" && e.NamedChildCount() > 0 {
			e = e.NamedChild(0)
		}
		if x := part(e); x != nil {
			out.SourceNodes = append(out.SourceNodes, p.pythonFlowItem(x, c, depth))
		}
	}
	return out
}

func pyFlowHasInterpolation(n *sitter.Node) bool {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if n.NamedChild(i).Type() == "interpolation" {
			return true
		}
	}
	return false
}

func (p *PythonParser) pythonFlowMember(key string, obj *sitter.Node, c *pyFlowCtx, depth int) *SourceNode {
	if obj == nil {
		return nil
	}
	inner := p.pythonTreeSources(obj, c, depth)
	if len(inner) == 0 {
		return nil
	}
	return &SourceNode{Type: sourceNodeMember, Name: key, SourceNodes: inner}
}

// pythonFlowCall is the CALL of call n, or, given the CALL_RESULT a value
// walk reads of it, that node with what a flow reads added: its receiver,
// its start column and, for a closure of the function, what it returns.
// A CALL also carries its positional arguments in order.
func (p *PythonParser) pythonFlowCall(n *sitter.Node, resolved *SourceNode, c *pyFlowCtx, depth int) *SourceNode {
	fn := n.ChildByFieldName("function")
	if fn == nil {
		return resolved
	}
	out := resolved
	if out == nil {
		out = &SourceNode{Type: sourceNodeCall, Name: fn.Content(c.src)}
		if text := n.Content(c.src); len(text) <= flowTextMax {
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
	if fn.Type() == "attribute" {
		if r := p.pythonTreeSources(fn.ChildByFieldName("object"), c, depth); len(r) > 0 {
			out.SourceNodes = append(out.SourceNodes, SourceNode{Type: sourceNodeReceiver, SourceNodes: r})
		}
	}
	if resolved == nil {
		if list := pythonArgumentListChild(n); list != nil {
			for i := 0; i < int(list.NamedChildCount()); i++ {
				arg := list.NamedChild(i)
				if arg.Type() == pythonNodeComment || arg.Type() == "keyword_argument" || arg.Type() == "dictionary_splat" {
					continue
				}
				if arg.Type() == "list_splat" && arg.NamedChildCount() > 0 {
					arg = arg.NamedChild(0)
				}
				out.SourceNodes = append(out.SourceNodes, p.pythonFlowItem(arg, c, depth+1))
			}
		}
	}
	if fn.Type() == "identifier" {
		out.SourceNodes = append(out.SourceNodes, p.pythonClosureReturns(fn, c)...)
	}
	return out
}

// pythonClosureReturns are what the closure fn names returns, each marked
// as the call's return value.
func (p *PythonParser) pythonClosureReturns(fn *sitter.Node, c *pyFlowCtx) []SourceNode {
	scopes := p.flowScopes(c.src, c.filePath)
	s := scopes.scopeOf(fn)
	if s == nil {
		return nil
	}
	body := s.closures[fn.Content(c.src)]
	if body == nil {
		return nil
	}
	k := [2]uint32{body.StartByte(), body.EndByte()}
	if scopes.returning[k] {
		return nil
	}
	scopes.returning[k] = true
	defer delete(scopes.returning, k)
	out := p.pythonFlowReturns(body, c)
	for i := range out {
		out[i].Flow = &SourceFlow{ReturnValue: true}
	}
	return out
}

// pythonFlowReturns are what the function whose body is body returns,
// outside the functions, classes and lambdas in it, as nodes no value walk
// reads (flowReturn).
func (p *PythonParser) pythonFlowReturns(body *sitter.Node, c *pyFlowCtx) []SourceNode {
	var out []SourceNode
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		switch n.Type() {
		case "function_definition", "class_definition", "lambda", "decorated_definition":
			return
		case "return_statement":
			if n.NamedChildCount() > 0 {
				out = append(out, flowReturns(p.pythonTreeSources(n.NamedChild(0), c, 0))...)
			}
			return
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i))
		}
	}
	for i := 0; i < int(body.NamedChildCount()); i++ {
		walk(body.NamedChild(i))
	}
	return out
}

// flowReturns are the returned sources nodes as no value walk reads them:
// a LOCAL stands for the VARIABLE of the same local.
func flowReturns(nodes []SourceNode) []SourceNode {
	var out []SourceNode
	for _, n := range nodes {
		if n.Type == "VARIABLE" && hasLocal(nodes, n.Name) {
			continue
		}
		if r, ok := flowReturn(n); ok {
			out = append(out, r)
		}
	}
	return out
}

func hasLocal(nodes []SourceNode, name string) bool {
	for i := range nodes {
		if nodes[i].Type == sourceNodeLocal && nodes[i].Name == name {
			return true
		}
	}
	return false
}

// pythonFlowLocal is the LOCAL of the name n: a parameter, else every value
// the function binds to it.
func (p *PythonParser) pythonFlowLocal(n *sitter.Node, c *pyFlowCtx) *SourceNode {
	name := n.Content(c.src)
	s := p.flowScopes(c.src, c.filePath).scopeOf(n)
	if s == nil {
		return &SourceNode{Type: sourceNodeLocal, Name: name}
	}
	if i, ok := s.params[name]; ok {
		return &SourceNode{Type: sourceNodeLocal, Name: name, SourceNodes: []SourceNode{{Type: "PARAMETER", Name: name, ParameterIndex: i}}}
	}
	if len(s.binds[name]) == 0 {
		return &SourceNode{Type: sourceNodeLocal, Name: name}
	}
	if m, ok := s.memo[name]; ok {
		return m
	}
	if p.flowB == nil {
		p.flowB = &flowBuild{}
	}
	b := p.flowB
	if s.building[name] {
		b.cyclic = true
		return &SourceNode{Type: sourceNodeLocal, Name: name}
	}
	s.building[name] = true
	outer := b.cyclic
	b.cyclic = false
	v := &SourceNode{Type: sourceNodeLocal, Name: name}
	for _, bind := range s.binds[name] {
		t := flowNodes(p.pythonTreeSources(bind.value, c, 0))
		if len(t) == 0 {
			continue
		}
		if bind.store {
			v.SourceNodes = append(v.SourceNodes, SourceNode{Type: sourceNodeOperation, DeclaredType: "dict", SourceNodes: []SourceNode{{Type: "FIELD", Name: bind.key, SourceNodes: t}}})
			continue
		}
		v.SourceNodes = append(v.SourceNodes, t...)
	}
	delete(s.building, name)
	if !b.cyclic {
		s.memo[name] = v
	}
	b.cyclic = b.cyclic || outer
	return v
}

// flowTextMax caps the source text kept of a call.
const flowTextMax = 512

// pythonDictKey is a dict key written as a plain string literal, else "*".
func pythonDictKey(n *sitter.Node, src []byte) string {
	if n == nil || n.Type() != "string" {
		return "*"
	}
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if n.NamedChild(i).Type() == "interpolation" {
			return "*"
		}
	}
	if key, ok := pyStringLiteral(n.Content(src)); ok {
		return key
	}
	return "*"
}

// pyStringLiteral is the text of a one-line, unprefixed or r/u-prefixed
// string literal.
func pyStringLiteral(text string) (string, bool) {
	text = strings.TrimLeft(text, "rRuU")
	if len(text) < 2 || (text[0] != '"' && text[0] != '\'') || text[len(text)-1] != text[0] {
		return "", false
	}
	inner := text[1 : len(text)-1]
	if strings.ContainsAny(inner, "\"'\\\n") {
		return "", false
	}
	return inner, true
}
