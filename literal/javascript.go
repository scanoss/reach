// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literal

import (
	"strconv"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// JavaScript names the reader of JavaScript expressions; TypeScript reads as JavaScript.
const JavaScript = "javascript"

var javascriptLanguage = &language{grammar: typescript.GetLanguage(), read: reader.javascript}

// javascript reads an expression: its value, or the expression as written
// when it is no literal.
func (r reader) javascript(n *sitter.Node) any {
	if v, ok := r.jsLiteral(n); ok {
		return v
	}
	return Expr(r.text(n))
}

// jsLiteral is the value of a node that reads as data, a name or a call.
func (r reader) jsLiteral(n *sitter.Node) (any, bool) {
	switch n.Type() {
	case "parenthesized_expression", "as_expression", "satisfies_expression", "non_null_expression", "type_assertion":
		operand := castOperand(n)
		if operand == nil {
			return nil, false
		}
		return r.javascript(operand), true
	case "string":
		return asValue(jsString(r.text(n)))
	case "template_string":
		if hasSubstitution(n) {
			return nil, false
		}
		text := r.text(n)
		return text[1 : len(text)-1], true
	case "number":
		return Number(r.text(n)), true
	case "unary_expression":
		return asValue(r.negative(n, r.javascript))
	case "true":
		return true, true
	case "false":
		return false, true
	case "null", "undefined":
		return nil, true
	case "identifier":
		return jsName(r.text(n)), true
	case "array":
		return r.jsArray(n), true
	case "object":
		return r.jsObject(n), true
	case "call_expression", "new_expression":
		return asValue(r.jsCall(n))
	default:
		return nil, false
	}
}

// jsName is an identifier read as a value: undefined is no name.
func jsName(name string) any {
	if name == "undefined" {
		return nil
	}
	return Name(name)
}

// castOperand is the expression a cast or a pair of parentheses wraps.
func castOperand(n *sitter.Node) *sitter.Node {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if c := n.NamedChild(i); !strings.HasSuffix(c.Type(), "type") && c.Type() != "type_arguments" {
			return c
		}
	}
	return nil
}

func hasSubstitution(n *sitter.Node) bool {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		if n.NamedChild(i).Type() == "template_substitution" {
			return true
		}
	}
	return false
}

func (r reader) jsArray(n *sitter.Node) List {
	out := List{}
	for _, c := range namedChildren(n) {
		if c.Type() == "spread_element" {
			out = append(out, r.spread(c, r.javascript(c.NamedChild(0))))
			continue
		}
		out = append(out, r.entry(c, "", r.javascript(c)))
	}
	return out
}

func (r reader) jsObject(n *sitter.Node) Map {
	out := Map{}
	for _, c := range namedChildren(n) {
		switch c.Type() {
		case "pair":
			out = append(out, r.jsPair(c))
		case "shorthand_property_identifier":
			out = append(out, r.entry(c, r.text(c), Name(r.text(c))))
		case "spread_element":
			out = append(out, r.spread(c, r.javascript(c.NamedChild(0))))
		default:
			// A method or accessor: a key whose value is no data.
			out = append(out, Entry{KeyExpr: r.text(c), Value: Expr(r.text(c)), Line: r.line + int(c.StartPoint().Row)})
		}
	}
	return out
}

func (r reader) jsPair(n *sitter.Node) Entry {
	key := n.ChildByFieldName("key")
	e := r.entry(n, "", r.javascript(n.ChildByFieldName("value")))
	if k, ok := r.jsKey(key); ok {
		e.Key = k
	} else {
		e.KeyExpr = r.text(key)
	}
	return e
}

func (r reader) jsKey(n *sitter.Node) (string, bool) {
	if n == nil {
		return "", false
	}
	switch n.Type() {
	case "property_identifier", "number":
		return r.text(n), true
	case "string":
		return jsString(r.text(n))
	default:
		return "", false
	}
}

// jsCall reads a call or construction; false when it spreads an argument.
func (r reader) jsCall(n *sitter.Node) (Call, bool) {
	args := n.ChildByFieldName("arguments")
	if args == nil || args.Type() != "arguments" {
		return Call{}, false
	}
	call := Call{Text: r.text(n), Args: List{}}
	for _, c := range namedChildren(args) {
		if c.Type() == "spread_element" {
			return Call{}, false
		}
		call.Args = append(call.Args, r.entry(c, "", r.javascript(c)))
	}
	return call, true
}

// jsString is the value of a quoted string as written.
func jsString(quoted string) (string, bool) {
	if len(quoted) < 2 {
		return "", false
	}
	body := quoted[1 : len(quoted)-1]
	if quoted[0] == '\'' {
		body = strings.ReplaceAll(strings.ReplaceAll(body, `\'`, `'`), `"`, `\"`)
	}
	s, err := strconv.Unquote(`"` + body + `"`)
	return s, err == nil
}
