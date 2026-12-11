// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// Python property reads. Reading `request.http_range` runs the getter a
// property-like decorator wraps (@property, @functools.cached_property, a
// @reify descriptor), as a call does: a flaw in a getter is reached by
// reading the attribute. The parser records every attribute read as a
// candidate call of a getter of that name; once the build knows every
// declaration, a candidate stays only when it resolves to a property getter
// of the build (directly, through the reader's own class, or up the class's
// method resolution order), and is dropped otherwise: reading a field or a
// plain method calls nothing. A read of a getter outside the build (an
// application reading a dependency's property) is dropped too, since its
// target cannot be told from a field there.

// pythonPropertyDecorators are the decorator names, last dotted segment, that
// make a method a getter run on attribute read.
var pythonPropertyDecorators = map[string]bool{
	"property": true, "cached_property": true, "reify": true, "abstractproperty": true,
}

// pythonIsPropertyGetter reports whether a function definition is wrapped by
// a property-like decorator.
func pythonIsPropertyGetter(def *sitter.Node, src []byte) bool {
	parent := def.Parent()
	if parent == nil || parent.Symbol() != pythonSyms.decoratedDefinition {
		return false
	}
	for i := 0; i < int(parent.NamedChildCount()); i++ {
		child := parent.NamedChild(i)
		if child.Symbol() != pythonSyms.decorator || child.NamedChildCount() == 0 {
			continue
		}
		expr := child.NamedChild(0)
		if expr.Symbol() != pythonSyms.identifier && expr.Symbol() != pythonSyms.attribute {
			continue
		}
		text := expr.Content(src)
		if pythonPropertyDecorators[text[strings.LastIndex(text, ".")+1:]] {
			return true
		}
	}
	return false
}

// pythonIsAttributeRead reports whether an attribute node's value is read:
// not the function of a call (a call of it is recorded as one), not an
// assignment or del target.
func pythonIsAttributeRead(node *sitter.Node) bool {
	parent := node.Parent()
	if parent == nil {
		return true
	}
	switch parent.Type() {
	case "call":
		f := parent.ChildByFieldName("function")
		return f == nil || !sameNode(f, node)
	case "assignment":
		l := parent.ChildByFieldName("left")
		return l == nil || !sameNode(l, node)
	case "delete_statement", "decorator":
		return false
	}
	return true
}

// recordPythonPendingPropertyRead records an attribute read with the scope
// recordPythonPendingCall would give a call at the same place.
func recordPythonPendingPropertyRead(node *sitter.Node, layer *pythonBindingLayer, fw *pythonFileWalk, activeFunc, activeClassDirect *pythonScope, moduleDirect bool) {
	pc := pythonPendingCall{node: node, layer: layer, propertyRead: true}
	switch {
	case activeFunc != nil:
		activeFunc.pending = append(activeFunc.pending, pc)
	case activeClassDirect != nil:
		activeClassDirect.pending = append(activeClassDirect.pending, pc)
	case moduleDirect:
		fw.moduleScope.pending = append(fw.moduleScope.pending, pc)
	}
}

// parsePythonPropertyRead keys an attribute read as the call `<read>()` would
// be keyed, marked as a property read.
func (p *PythonParser) parsePythonPropertyRead(node *sitter.Node, src []byte, filePath string, analysis *FileAnalysis, bindings pythonBindings) *FunctionCall {
	line := int(node.StartPoint().Row) + 1
	call := p.parseAttributeCall(node, src, filePath, line, int(node.StartPoint().Column)+1, int(node.EndPoint().Column)+1, nil, analysis, bindings, "", "")
	if call == nil {
		return nil
	}
	call.EndLine = int(node.EndPoint().Row) + 1
	call.pythonPropertyRead = true
	return call
}

// settlePythonPropertyReads keeps the property reads that resolve to a
// property getter of the build, pointed at that getter, and drops the rest.
func settlePythonPropertyReads(graph *CallGraph, idx *pythonClassIndex) {
	for _, fn := range graph.Functions {
		kept := fn.Calls[:0]
		for _, call := range fn.Calls {
			if call.pythonPropertyRead {
				getter, ok := pythonPropertyGetter(graph, idx, call.Callee)
				if !ok {
					continue
				}
				call.Callee = getter
			}
			kept = append(kept, call)
		}
		fn.Calls = kept
	}
}

func pythonPropertyGetter(graph *CallGraph, idx *pythonClassIndex, callee FunctionID) (FunctionID, bool) {
	key := callee.String()
	decl, ok := graph.Functions[key]
	if !ok {
		if inherited, found := idx.typedMethodDeclaration(graph, callee, key); found {
			decl, ok = graph.Functions[inherited]
		}
	}
	if !ok || decl == nil || !decl.pythonProperty {
		return FunctionID{}, false
	}
	return decl.ID, true
}

// pythonHasPendingCall reports a pending call that is not a property read:
// a candidate read alone does not make a declaration worth graphing.
func pythonHasPendingCall(pending []pythonPendingCall) bool {
	for _, pc := range pending {
		if !pc.propertyRead {
			return true
		}
	}
	return false
}

// pythonHasCall reports a call that is not a property read candidate.
func pythonHasCall(calls []FunctionCall) bool {
	for i := range calls {
		if !calls[i].pythonPropertyRead {
			return true
		}
	}
	return false
}
