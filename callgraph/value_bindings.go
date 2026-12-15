// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// ValueBinding is a plain name assigned a string, list or map literal
// (Python string, list, tuple, set or dict; JavaScript string, array or
// object), with the line the value starts on, the key of the function the
// assignment is in and the value's source text. A list or map literal written
// as a call's argument is recorded too, with no name: it places the
// literal's entries in the file.
type ValueBinding struct {
	Name      string
	Line      int
	CallerKey string
	Text      string
}

// maxValueBindingText bounds a recorded value: a larger one is data, not configuration.
const maxValueBindingText = 16 << 10

// WithValueBindings makes the Python and Node parsers record each file's
// value bindings (ValueBinding), for a reader that resolves a name passed to
// a call to the literal it holds. Off by default.
func WithValueBindings(on bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.valueBindings = on
	}
}

var (
	pythonContainerKinds = map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true}
	nodeContainerKinds   = map[string]bool{"array": true, "object": true}
	pythonValueKinds     = map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true, "string": true, "concatenated_string": true}
	nodeValueKinds       = map[string]bool{"array": true, "object": true, "string": true, "template_string": true}
	argumentListKinds    = map[string]bool{"argument_list": true, "arguments": true}
)

// collectValueBindings lists, in source order, the assignments of a plain
// name to a value literal (Python `X = [...]`, `X: T = {...}`; Node
// `const X = {...}` and `X = "..."`) and the list and map literals written
// as call arguments.
func collectValueBindings(root *sitter.Node, src []byte, functions []FunctionDecl, modulePath string, python bool) []ValueBinding {
	moduleKey := FunctionID{Package: modulePath, Name: moduleInitMethodName}.String()
	var out []ValueBinding
	kinds, containers := nodeValueKinds, nodeContainerKinds
	if python {
		kinds, containers = pythonValueKinds, pythonContainerKinds
	}
	add := func(name string, v *sitter.Node) {
		if v.EndByte()-v.StartByte() > maxValueBindingText {
			return
		}
		line := int(v.StartPoint().Row) + 1
		out = append(out, ValueBinding{
			Name: name, Line: line, Text: v.Content(src),
			CallerKey: enclosingFunctionKeyAt(functions, line, int(v.StartPoint().Column)+1, moduleKey),
		})
	}
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if n == nil {
			return
		}
		if argumentListKinds[n.Type()] {
			for i := 0; i < int(n.NamedChildCount()); i++ {
				arg := n.NamedChild(i)
				if arg.Type() == "keyword_argument" {
					arg = arg.ChildByFieldName("value")
				}
				if arg != nil && containers[unwrapValueCast(arg).Type()] {
					add("", unwrapValueCast(arg))
				}
			}
		}
		var name, value *sitter.Node
		switch n.Type() {
		case "assignment":
			if python {
				name, value = n.ChildByFieldName("left"), n.ChildByFieldName("right")
			}
		case nodeVariableDeclarator:
			name, value = n.ChildByFieldName("name"), n.ChildByFieldName("value")
		case nodeAssignmentExpression:
			name, value = n.ChildByFieldName("left"), n.ChildByFieldName("right")
		}
		if name != nil && value != nil && name.Type() == "identifier" {
			if v := unwrapValueCast(value); kinds[v.Type()] {
				add(name.Content(src), v)
			}
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i))
		}
	}
	walk(root)
	return out
}

// unwrapValueCast reads a TypeScript `as`/`satisfies` cast as its operand.
func unwrapValueCast(n *sitter.Node) *sitter.Node {
	for n.Type() == "as_expression" || n.Type() == "satisfies_expression" || n.Type() == "parenthesized_expression" {
		if n.NamedChildCount() == 0 {
			break
		}
		n = n.NamedChild(0)
	}
	return n
}

// enclosingFunctionKeyAt is the key of the innermost function whose span
// holds line:col (columns only when the span records them), else fallback.
func enclosingFunctionKeyAt(functions []FunctionDecl, line, col int, fallback string) string {
	key := fallback
	bestLine, bestCol := 0, 0
	for i := range functions {
		fn := &functions[i]
		if fn.ID.Name == moduleInitMethodName && fn.ID.Type == "" {
			continue
		}
		if line < fn.StartLine || line > fn.EndLine {
			continue
		}
		if fn.StartCol > 0 && ((line == fn.StartLine && col < fn.StartCol) || (line == fn.EndLine && fn.EndCol > 0 && col >= fn.EndCol)) {
			continue
		}
		if fn.StartLine > bestLine || (fn.StartLine == bestLine && fn.StartCol > bestCol) {
			key, bestLine, bestCol = fn.ID.String(), fn.StartLine, fn.StartCol
		}
	}
	return key
}
