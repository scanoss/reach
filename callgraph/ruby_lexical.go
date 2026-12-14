// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// A relative A::B.new can refer to an enclosing module's A, not just
// top-level A. Only use the caller's owner as a nesting stack when every
// enclosing scope was written separately: class X::Y does not open X.
func rubyRelativeConstructor(receiver *sitter.Node, src []byte) bool {
	if receiver.Type() != rubyNodeScopeResolution || strings.HasPrefix(receiver.Content(src), "::") {
		return false
	}
	for n := receiver.Parent(); n != nil; n = n.Parent() {
		if n.Type() == rubyNodeSingletonMethod || n.Type() == "singleton_class" {
			return false
		}
		if n.Type() == rubyNodeModule || n.Type() == rubyNodeClass {
			if name := n.ChildByFieldName("name"); name == nil || name.Type() != rubyNodeConstant {
				return false
			}
		}
	}
	return true
}

// rubyBindings includes empty namespaces and constant assignments: even
// without methods of their own these can shadow a name in an outer scope.
type rubyBindings map[string]string

func (b rubyBindings) record(path, kind string) {
	if prior := b[path]; prior != "" && prior != kind {
		kind = rubyNodeAssignment
	}
	b[path] = kind
}

func (b rubyBindings) assignment(n *sitter.Node, src []byte, owner string) {
	left := n.ChildByFieldName("left")
	if left == nil {
		return
	}
	switch left.Type() {
	case rubyNodeConstant, rubyNodeScopeResolution:
		path := left.Content(src)
		if owner != "" && !strings.HasPrefix(path, "::") {
			path = owner + "::" + path
		}
		b.record(rubyConstantName(path), rubyNodeAssignment)
	case rubyNodeInstanceVariable:
		// The constructor index counts assignments from calls only.
		if rhs := n.ChildByFieldName("right"); n.Type() != rubyNodeAssignment || rhs == nil || rhs.Type() != rubyNodeCall {
			b.record(owner+"\x00"+left.Content(src), rubyNodeAssignment)
		}
	}
}

// rubyLexicalMethod only adds a route when exactly one lexical scope
// declares the first constant, its full path is a class, and the class
// declares the instance method itself. No suffix or inherited guesses.
func rubyLexicalMethod(graph *CallGraph, index rubyLocalIndex, fn *FunctionDecl, call FunctionCall) *FunctionDecl {
	head, _, _ := strings.Cut(call.Callee.Type, "::")
	bindings := graph.rubyBindings
	if bindings[head] != "" {
		return nil
	}
	var class string
	for scope := fn.ID.Type; scope != ""; {
		if bindings[scope+"::"+head] != "" {
			if class != "" || bindings[scope+"::"+head] == rubyNodeAssignment {
				return nil
			}
			class = scope + "::" + call.Callee.Type
		}
		i := strings.LastIndex(scope, "::")
		if i < 0 {
			break
		}
		scope = scope[:i]
	}
	if bindings[class] != rubyNodeClass {
		return nil
	}
	if _, custom := index[rubyLocalKey(class, rubyConstructorName, true)]; custom {
		return nil
	}
	name := BaseFunctionName(call.Callee.Name)
	if name == rubyConstructorName {
		if !call.StaticReceiver {
			return nil
		}
		name = rubyInitializeMethod
	}
	decl := index[rubyLocalKey(class, name, false)]
	if decl == nil || graph.rubyRedefined[decl.ID.String()] || decl == fn || len(decl.Parameters) != len(call.Arguments) {
		return nil
	}
	return decl
}
