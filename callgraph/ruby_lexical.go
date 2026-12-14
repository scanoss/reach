// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// A relative A::B can refer to an enclosing module's A, not just
// top-level A. Only use the caller's owner as a nesting stack when every
// enclosing scope was written separately: class X::Y does not open X.
func rubyRelativeConstant(receiver *sitter.Node, src []byte) bool {
	if receiver.Type() != rubyNodeScopeResolution {
		return false
	}
	// A scope can itself be an expression, as in provider()::Reader.
	scope := receiver
	for scope != nil && scope.Type() == rubyNodeScopeResolution {
		scope = scope.ChildByFieldName("scope")
	}
	if scope == nil || scope.Type() != rubyNodeConstant || strings.HasPrefix(receiver.Content(src), "::") {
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

// rubyOwnStatic recognizes the two class-side declaration forms whose
// receiver is the enclosing class or module itself. A singleton method
// defined on some other object does not belong to the enclosing constant.
func rubyOwnStatic(node *sitter.Node) bool {
	singleton := node.Type() == rubyNodeSingletonMethod
	if singleton {
		obj := node.ChildByFieldName("object")
		if obj == nil || obj.Type() != "self" {
			return false
		}
	}
	for n := node.Parent(); n != nil; n = n.Parent() {
		switch n.Type() {
		case rubyNodeClass, rubyNodeModule:
			return singleton
		case "singleton_class":
			obj := n.ChildByFieldName("value")
			if singleton || obj == nil || obj.Type() != "self" {
				return false
			}
			singleton = true
		case rubyNodeMethod, rubyNodeSingletonMethod, "block", "do_block":
			return false
		}
	}
	return false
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
// declares the first constant and the owner declares the method itself.
// No suffix or inherited guesses.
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
	name := BaseFunctionName(call.Callee.Name)
	if call.rubyRelativeStatic {
		// Check intermediate constants too: an assignment can hide a module
		// even when the file defining its method is present.
		for path := class; ; {
			if bindings[path] != rubyNodeClass && bindings[path] != rubyNodeModule {
				return nil
			}
			i := strings.LastIndex(path, "::")
			if i < 0 {
				break
			}
			path = path[:i]
		}
	} else {
		if bindings[class] != rubyNodeClass {
			return nil
		}
		if _, custom := index[rubyLocalKey(class, rubyConstructorName, true)]; custom {
			return nil
		}
		if name == rubyConstructorName {
			if !call.StaticReceiver {
				return nil
			}
			name = rubyInitializeMethod
		}
	}
	decl := index[rubyLocalKey(class, name, call.rubyRelativeStatic)]
	if decl == nil || graph.rubyRedefined[decl.ID.String()] || decl == fn || len(decl.Parameters) != len(call.Arguments) {
		return nil
	}
	if call.rubyRelativeStatic && !decl.rubyOwnStatic {
		return nil
	}
	return decl
}
