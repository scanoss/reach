// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"

	sitter "github.com/smacker/go-tree-sitter"
)

// node_value_mixins.go follows the two ways a package gives an object
// members no member write names (graph-algo-node-19):
//
//   - a mixin copies another object's members into it: express builds its
//     application with `mixin(app, proto, false)` (merge-descriptors), and
//     `Object.assign(target, src)`, `merge(target, src)` (utils-merge) and
//     `Object.setPrototypeOf(target, src)` do the same. A member of the
//     target is also a member of each source;
//   - a function written in place through a computed key whose key the
//     source does not spell
//     (`app[method] = function () {..}` inside `methods.forEach`, express's
//     route methods) may set any member, so a member read on that object
//     that no named write or declaration answers reads the written value.
//     This is the field-insensitive fallback JavaScript call graphs use for
//     dynamic property writes, bounded to the object written: the same
//     binding, not every object that shares the name.
//
// Before, a call of `express().get(..)` reached no function of express (its
// key had no export) and a stitch fell back to the functions named get
// (getters that only throw), which reached nothing: an application that
// only routes with app.get read qs.parse unreachable although express's
// router runs its query parser for every request.

// nodeAnyMember names, in an access key, the member a computed write sets
// under a key only known at run time: `express.(default()).[*]`. A stitch
// reads it for a member of that value no export names (nodeAnyMemberKey in
// graphfrag).
const nodeAnyMember = "[*]"

// nodeMixinSourceCap bounds the sources one object's members are read from.
const nodeMixinSourceCap = 8

// nodeMixinPackages are the packages whose default export copies the
// members of its later arguments into its first.
var nodeMixinPackages = map[string]bool{
	"merge-descriptors": true,
	"utils-merge":       true,
	"setprototypeof":    true,
	"object-assign":     true,
}

// nodeMixinGlobals are the global calls that do the same.
var nodeMixinGlobals = map[string]bool{
	"Object.assign":          true,
	"Object.setPrototypeOf":  true,
	"Reflect.setPrototypeOf": true,
}

// mixinCalls indexes the module's mixin calls by the text of their first
// argument (a plain name): calls of a global listed in nodeMixinGlobals, or
// of a name the module binds to a package listed in nodeMixinPackages
// (`var mixin = require('merge-descriptors')`, `import merge from
// 'utils-merge'`). The callee is matched by its text here, so that a member
// lookup, which reads this index for every member nothing else answers,
// costs a map read in a module that mixes nothing in (lodash).
func (m *nodeShapeModule) mixinCalls() map[string][]*sitter.Node {
	if m.mixins != nil {
		return m.mixins
	}
	m.mixins = make(map[string][]*sitter.Node)
	mixers := make(map[string]bool)
	for name, imp := range m.imports() {
		if nodeMixinPackages[imp.spec] && (imp.name == "" || imp.name == nodeDefaultExport) {
			mixers[name] = true
		}
	}
	m.walk(func(n *sitter.Node) {
		if n.Type() != nodeVariableDeclarator {
			return
		}
		name, value := n.ChildByFieldName(nodeFieldName), nodeUnwrapValue(n.ChildByFieldName("value"))
		if name == nil || value == nil || name.Type() != goNodeIdentifier || value.Type() != nodeCallExpression {
			return
		}
		callee, args := value.ChildByFieldName("function"), value.ChildByFieldName("arguments")
		if callee == nil || args == nil || callee.Content(m.src) != "require" || args.NamedChildCount() != 1 {
			return
		}
		if spec, ok := canonicalNodeStringLiteral(args.NamedChild(0).Content(m.src)); ok && nodeMixinPackages[unquoteNodeString(spec)] {
			mixers[name.Content(m.src)] = true
		}
	})
	m.walk(func(n *sitter.Node) {
		if n.Type() != nodeCallExpression {
			return
		}
		callee, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
		if callee == nil || args == nil || args.NamedChildCount() < 2 {
			return
		}
		if text := callee.Content(m.src); !nodeMixinGlobals[text] && !mixers[text] {
			return
		}
		target := args.NamedChild(0)
		if target.Type() != goNodeIdentifier {
			return
		}
		text := target.Content(m.src)
		m.mixins[text] = append(m.mixins[text], n)
	})
	return m.mixins
}

// sameBinding reports whether the name base read at n is the binding v is
// declared under: the scope that declares it there declares v. Only a
// plain name is compared so; a member path (`module.exports`) is read as a
// value (holds).
func (q *nodeValueQuery) sameBinding(v nodeShapeValue, base string, n *sitter.Node, depth int) bool {
	if n.Type() != goNodeIdentifier {
		return q.holds(v, n, depth)
	}
	scope := v.m.declaringScope(n, base)
	return scope != nil && sameSyntaxNode(scope, v.m.declaringScope(v.n, base))
}

// mixinCallee reports whether the callee of call copies members: a global
// listed in nodeMixinGlobals, or the default export of a package listed in
// nodeMixinPackages.
func (q *nodeValueQuery) mixinCallee(m *nodeShapeModule, call *sitter.Node, depth int) bool {
	callee := call.ChildByFieldName("function")
	if callee == nil {
		return false
	}
	if nodeMixinGlobals[callee.Content(m.src)] {
		return true
	}
	if callee.Type() != goNodeIdentifier {
		return false
	}
	for _, v := range q.values(m, callee, depth+1) {
		if v.external != nil && len(v.external.steps) == 0 && nodeMixinPackages[v.external.module] {
			return true
		}
	}
	return false
}

// mixinSources lists the objects whose members a mixin copies into v: the
// later arguments of each mixin call whose first argument is v's binding.
func (q *nodeValueQuery) mixinSources(v nodeShapeValue, depth int) []nodeShapeValue {
	if v.external != nil || v.module || v.instance || depth > nodeShapeDepth {
		return nil
	}
	if len(v.m.mixinCalls()) == 0 {
		return nil
	}
	var out []nodeShapeValue
	for _, base := range v.m.valueNames(v) {
		for _, call := range v.m.mixinCalls()[base] {
			if len(out) >= nodeMixinSourceCap || !q.mixinCallee(v.m, call, depth) {
				continue
			}
			args := call.ChildByFieldName("arguments")
			if !q.sameBinding(v, base, args.NamedChild(0), depth) {
				continue
			}
			for i := 1; i < int(args.NamedChildCount()); i++ {
				for _, src := range q.values(v.m, args.NamedChild(i), depth+1) {
					if !src.same(v) {
						out = appendNodeValues(out, src)
					}
				}
			}
		}
	}
	return out
}

// holds reports whether the expression at n, read where it is written, may
// be the value v: the same binding, not another object of the same name.
func (q *nodeValueQuery) holds(v nodeShapeValue, n *sitter.Node, depth int) bool {
	return slices.ContainsFunc(q.values(v.m, n, depth+1), v.same)
}

// mixinMember is the member name of v that a mixin source holds.
func (q *nodeValueQuery) mixinMember(v nodeShapeValue, name string, depth int) []nodeShapeValue {
	var out []nodeShapeValue
	for _, src := range q.mixinSources(v, depth) {
		found := q.member(src, name, depth+1)
		if len(found) == 0 && src.module {
			// A module mixed in (`mixin(app, require('./application'))`)
			// holds what it writes into its exports by computed key. Only
			// here: a module's own names are looked up through moduleMember
			// for every free name it calls, which this must not answer.
			found = q.moduleComputedMembers(src.m, name, depth+1)
		}
		out = appendNodeValues(out, found...)
	}
	return out
}

// computedMembers is what the module writes into v through a computed key
// that may be name: a key the source does not spell as a string, or spells
// as name. An empty name asks for every such write (nodeAnyMember).
func (q *nodeValueQuery) computedMembers(v nodeShapeValue, name string, depth int) []nodeShapeValue {
	if v.external != nil || depth > nodeShapeDepth {
		return nil
	}
	if !v.m.writesFunctionsByKey() {
		return nil
	}
	var out []nodeShapeValue
	for _, base := range v.m.valueNames(v) {
		writes := v.m.elementWrites()[base]
		if len(writes) > nodeElementWriteCap {
			continue
		}
		for _, w := range writes {
			if !nodeWrittenFunction(w.value) || !q.sameBinding(v, base, w.at.ChildByFieldName("object"), depth) {
				continue
			}
			if name != "" {
				if keys := q.strings(v.m, w.at.ChildByFieldName("index"), depth+1); len(keys) > 0 && !slices.Contains(keys, name) {
					continue
				}
			}
			out = appendNodeValues(out, q.values(v.m, w.value, depth+1)...)
		}
	}
	return out
}

// moduleComputedMembers is what module m writes through a computed key
// that may be name into the object it exports, through `exports`,
// `module.exports` or a module-level alias of them (`var app = exports =
// module.exports = {}; app[method] = fn`, express's application). An empty
// name asks for every such write.
func (q *nodeValueQuery) moduleComputedMembers(m *nodeShapeModule, name string, depth int) []nodeShapeValue {
	tables := []string{nodeCommonJSExportsObject, nodeModuleExportsTarget}
	for alias := range m.assignments().aliases {
		tables = append(tables, alias)
	}
	slices.Sort(tables)
	var out []nodeShapeValue
	for _, table := range slices.Compact(tables) {
		writes := m.elementWrites()[table]
		if len(writes) > nodeElementWriteCap {
			continue
		}
		for _, w := range writes {
			if !nodeWrittenFunction(w.value) {
				continue
			}
			object := w.at.ChildByFieldName("object")
			if object.Type() == goNodeIdentifier && table != nodeCommonJSExportsObject {
				if scope := m.declaringScope(object, table); scope == nil || scope.Type() != nodeProgram {
					continue // a local of the same name, not the alias
				}
			}
			if name != "" {
				if keys := q.strings(m, w.at.ChildByFieldName("index"), depth+1); len(keys) > 0 && !slices.Contains(keys, name) {
					continue
				}
			}
			out = appendNodeValues(out, q.values(m, w.value, depth+1)...)
		}
	}
	return out
}

// anyMembers lists the values v holds under a key only known at run time:
// its own computed writes, and those of its mixin sources and of the object
// a module exports.
func (q *nodeValueQuery) anyMembers(v nodeShapeValue, depth int) []nodeShapeValue {
	if v.external != nil || depth > nodeShapeDepth || !q.spend() {
		return nil
	}
	if v.module {
		return q.moduleComputedMembers(v.m, "", depth)
	}
	out := q.computedMembers(v, "", depth)
	for _, src := range q.mixinSources(v, depth) {
		out = appendNodeValues(out, q.anyMembers(src, depth+1)...)
	}
	return out
}

// nodeWrittenFunction reports whether a computed write stores a function
// written in place (`app[method] = function () {..}`), the only writes the
// fallback reads: a value it would have to follow (`result[key] = value`,
// lodash's every loop) costs a value query per member lookup and names no
// method a call could run.
func nodeWrittenFunction(value *sitter.Node) bool {
	value = nodeUnwrapValue(value)
	if value == nil {
		return false
	}
	switch value.Type() {
	case nodeFunctionExpression, nodeArrowFunction, nodeGeneratorFunction:
		return true
	}
	return false
}

// writesFunctionsByKey reports whether the module writes any function in
// place through a computed key, so that a member lookup in a module that
// writes none skips naming the value (nodeValueNames walks the tree).
func (m *nodeShapeModule) writesFunctionsByKey() bool {
	if m.functionKeyWrites == 0 {
		m.functionKeyWrites = -1
		for _, writes := range m.elementWrites() {
			for _, w := range writes {
				if nodeWrittenFunction(w.value) {
					m.functionKeyWrites = 1
				}
			}
		}
	}
	return m.functionKeyWrites > 0
}

// valueNames is nodeValueNames(v), kept per syntax node: the fallbacks here
// name the value of every member lookup nothing else answers.
func (m *nodeShapeModule) valueNames(v nodeShapeValue) []string {
	key := [2]uint32{v.n.StartByte(), v.n.EndByte()}
	if names, ok := m.namesOf[key]; ok {
		return names
	}
	if m.namesOf == nil {
		m.namesOf = make(map[[2]uint32][]string)
	}
	names := nodeValueNames(v)
	m.namesOf[key] = names
	return names
}
