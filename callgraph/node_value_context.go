// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// node_value_context.go reads a call with the string constants it passes.
// A factory that picks what it returns by a name it is given reads, without
// the call, every value it may pick:
//
//	function createParserGetter(name) { return function get() { return loadParser(name) } }
//	function loadParser(parserName) {
//	  var parser = parsers[parserName]
//	  if (parser !== undefined) return parser
//	  switch (parserName) {
//	    case 'json': parser = require('./lib/types/json'); break
//	    case 'urlencoded': parser = require('./lib/types/urlencoded'); break
//	  }
//	  return (parsers[parserName] = parser)
//	}
//	Object.defineProperty(exports, 'urlencoded', { get: createParserGetter('urlencoded') })
//
// body-parser's `urlencoded` export is the urlencoded factory alone. What a
// call returns is read with each parameter the call fills with one string
// bound to that string, and a function it returns keeps those bindings for
// when it runs (a closure reads its maker's parameters). A `switch` on a
// name that holds one string then selects one case.

// nodeStringEnv binds parameters to the one string a call passed them, as a
// list each call extends.
type nodeStringEnv struct {
	key   nodeParamKey
	value string
	next  *nodeStringEnv
}

// lookup is the string the parameter is bound to.
func (e *nodeStringEnv) lookup(key nodeParamKey) (string, bool) {
	for ; e != nil; e = e.next {
		if e.key == key {
			return e.value, true
		}
	}
	return "", false
}

// nodeStringEnvCap bounds the bindings one environment holds, so a deep
// chain of calls cannot grow it without end.
const nodeStringEnvCap = 16

// bindArguments extends env with each parameter of the function f that the
// call fills with exactly one known string.
func (q *nodeValueQuery) bindArguments(m *nodeShapeModule, call *sitter.Node, f nodeShapeValue, env *nodeStringEnv, depth int) *nodeStringEnv {
	if !f.callable() || f.class() {
		return env
	}
	size := 0
	for e := env; e != nil; e = e.next {
		size++
	}
	site := nodeCallRef{m: m, n: call}
	at := nodeFunctionStart(f.m, f.n)
	for name := range f.m.parameters(f.n) {
		if size >= nodeStringEnvCap {
			break
		}
		param, ok := f.m.parameter(f.n, name)
		if !ok || param.member != "" {
			continue
		}
		if held, ok := q.boundString(m, site.argument(param.index)); ok {
			env = &nodeStringEnv{key: nodeParamKey{fn: at, name: name}, value: held, next: env}
			size++
		}
	}
	return env
}

// boundString is the one string an argument is: a string literal, or a
// parameter of a call being read that is bound to one. Nothing else is
// read, so a call passing no string costs no question.
func (q *nodeValueQuery) boundString(m *nodeShapeModule, arg *sitter.Node) (string, bool) {
	arg = nodeUnwrapValue(arg)
	if arg == nil {
		return "", false
	}
	switch arg.Type() {
	case nodeStringNode:
		if text, ok := canonicalNodeStringLiteral(arg.Content(m.src)); ok {
			return unquoteNodeString(text), true
		}
	case goNodeIdentifier:
		if q.env == nil {
			return "", false
		}
		if binding, ok := m.nameBinding(arg); ok && binding.param != nil {
			return q.env.lookup(nodeParamKey{fn: nodeFunctionStart(m, binding.param), name: arg.Content(m.src)})
		}
	}
	return "", false
}

// withEnv runs read with env as the query's bindings.
func (q *nodeValueQuery) withEnv(env *nodeStringEnv, read func() []nodeShapeValue) []nodeShapeValue {
	saved := q.env
	q.env = env
	defer func() { q.env = saved }()
	return read()
}

// closeOver gives the functions written inside f, among values, the
// bindings f ran with: a returned closure reads its maker's parameters.
func closeOver(values []nodeShapeValue, f nodeShapeValue, env *nodeStringEnv) []nodeShapeValue {
	if env == nil {
		return values
	}
	for i := range values {
		v := &values[i]
		if v.env == nil && v.callable() && v.m == f.m && nodeRangeWithin(v.n, f.n) {
			v.env = env
		}
	}
	return values
}

// switchCaseExcluded reports an assignment written in a `switch` case that
// cannot run: the switch reads a name that holds exactly one string, and
// the case tests a different string literal.
func (q *nodeValueQuery) switchCaseExcluded(m *nodeShapeModule, value *sitter.Node, depth int) bool {
	for n := value.Parent(); n != nil; n = n.Parent() {
		if isNodeFunctionLike(n.Type()) {
			return false
		}
		if n.Type() != "switch_case" {
			continue
		}
		body := n.Parent()
		if body == nil || body.Parent() == nil || body.Parent().Type() != "switch_statement" {
			return false
		}
		tests, ok := nodeSwitchCaseTests(n, m.src)
		if !ok {
			return false
		}
		held := q.strings(m, body.Parent().ChildByFieldName("value"), depth+1)
		if len(held) != 1 {
			return false
		}
		for _, test := range tests {
			if test == held[0] {
				return false
			}
		}
		return true
	}
	return false
}

// nodeSwitchCaseTests lists the string literals that run the code of the
// case: its own test and that of each case before it that falls through
// into it. ok is false when one of them is not a string literal, or a
// default label falls through into it.
func nodeSwitchCaseTests(c *sitter.Node, src []byte) ([]string, bool) {
	var out []string
	for at := c; at != nil; at = at.PrevNamedSibling() {
		if at != c && nodeCaseEndsFlow(at) {
			break
		}
		switch at.Type() {
		case "switch_case":
			test := at.ChildByFieldName("value")
			if test == nil || test.Type() != nodeStringNode {
				return nil, false
			}
			literal, ok := canonicalNodeStringLiteral(test.Content(src))
			if !ok {
				return nil, false
			}
			out = append(out, unquoteNodeString(literal))
		case goNodeComment:
		default:
			return nil, false
		}
	}
	return out, true
}

// nodeCaseEndsFlow reports a case whose last statement leaves the switch
// (break, return, throw, continue), so the next case does not run after it.
func nodeCaseEndsFlow(c *sitter.Node) bool {
	if c.Type() != "switch_case" && c.Type() != "switch_default" {
		return false
	}
	for i := int(c.NamedChildCount()) - 1; i >= 0; i-- {
		last := c.NamedChild(i)
		if last.Type() == goNodeComment {
			continue
		}
		if sameSyntaxNode(last, c.ChildByFieldName("value")) {
			return false // an empty case falls through
		}
		switch last.Type() {
		case "break_statement", goNodeReturnStatement, "throw_statement", "continue_statement":
			return true
		}
		return false
	}
	return false
}

// nodeWrapsFunction reports a callee that returns a function calling the
// function it is given, without calling it itself: a deprecation wrapper,
// depd's `deprecate.function(fn, msg)` (built with eval, so its own graph
// shows nothing) and Node's `util.deprecate(fn, msg)`. The call's result is
// the function handed over, and handing it over draws no edge: whoever calls
// the result reaches it. body-parser exports `deprecate.function(bodyParser)`
// at its top level, so an edge from there made loading express reach
// everything bodyParser does.
func (q *nodeValueQuery) wrapsFunction(m *nodeShapeModule, callee *sitter.Node, depth int) bool {
	if callee == nil {
		return false
	}
	switch callee.Type() {
	case nodeMemberExpression:
		if property := callee.ChildByFieldName("property"); property == nil || (property.Content(m.src) != "function" && property.Content(m.src) != "deprecate") {
			return false
		}
	case goNodeIdentifier:
		if callee.Content(m.src) != "deprecate" {
			return false
		}
	default:
		return false
	}
	for _, v := range q.values(m, callee, depth+1) {
		if v.external == nil || len(v.external.steps) == 0 {
			continue
		}
		steps := v.external.steps
		last := steps[len(steps)-1]
		switch v.external.module {
		case "depd":
			if last.name == "function" && !last.call && !last.ctor && len(steps) >= 2 && steps[len(steps)-2].call {
				return true
			}
		case "util", "node:util":
			if len(steps) == 1 && last.name == "deprecate" && !last.call && !last.ctor {
				return true
			}
		}
	}
	return false
}
