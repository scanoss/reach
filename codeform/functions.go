// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package codeform

import (
	"context"
	"errors"
	"fmt"
	"path"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/c"
	"github.com/smacker/go-tree-sitter/cpp"
	"github.com/smacker/go-tree-sitter/golang"
)

// ErrLanguage is a file whose language codeform does not read.
var ErrLanguage = errors.New("codeform: language not supported")

// Function is one function of a file, as Judge reads it.
type Function struct {
	Name               string
	StartLine, EndLine int
	runs               map[uint32]struct{}
}

type grammar struct {
	language  *sitter.Language
	functions map[string]bool // node types that are a function with a body
}

var (
	cGrammar   = grammar{c.GetLanguage(), map[string]bool{"function_definition": true}}
	cppGrammar = grammar{cpp.GetLanguage(), map[string]bool{"function_definition": true}}
	goGrammar  = grammar{golang.GetLanguage(), map[string]bool{"function_declaration": true, "method_declaration": true}}
)

func grammarOf(name string) (grammar, bool) {
	switch strings.ToLower(path.Ext(name)) {
	case ".c":
		return cGrammar, true
	case ".h", ".cc", ".cpp", ".cxx", ".c++", ".cp", ".hh", ".hpp", ".hxx", ".h++", ".inl":
		return cppGrammar, true
	case ".go":
		return goGrammar, true
	}
	return grammar{}, false
}

// Supported reports whether codeform reads the language of the file name.
func Supported(name string) bool {
	_, ok := grammarOf(name)
	return ok
}

// Functions reads the functions of a file. The language comes from the
// extension of name; any other is ErrLanguage. A file that does not parse
// whole gives the functions that do.
func Functions(name string, src []byte) ([]Function, error) {
	g, ok := grammarOf(name)
	if !ok {
		return nil, fmt.Errorf("%w: %s", ErrLanguage, path.Ext(name))
	}
	parser := sitter.NewParser()
	defer parser.Close()
	parser.SetLanguage(g.language)
	tree, err := parser.ParseCtx(context.Background(), nil, src)
	if err != nil {
		return nil, fmt.Errorf("codeform: parse %s: %w", name, err)
	}
	defer tree.Close()
	var out []Function
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if g.functions[n.Type()] && !isBlock(n) {
			if t := tokens(src[n.StartByte():n.EndByte()]); len(t) >= minTokens {
				out = append(out, Function{Name: functionName(n, src), StartLine: int(n.StartPoint().Row) + 1, EndLine: int(n.EndPoint().Row) + 1, runs: runsOf(t)})
			}
			return
		}
		for i := range int(n.NamedChildCount()) {
			walk(n.NamedChild(i))
		}
	}
	walk(tree.RootNode())
	return out, nil
}

// isBlock reports whether a C or C++ function_definition is another block that
// the grammar took for one, because a macro stands where it expects a type:
// EXPORT namespace x {...} or class EXPORT x {...}. What it declares is a bare
// name, without parameters. The functions are inside it.
func isBlock(n *sitter.Node) bool {
	d := n.ChildByFieldName("declarator")
	return d != nil && (d.Type() == "identifier" || d.Type() == "qualified_identifier")
}

// functionName is the last segment of a function's name, or "".
func functionName(n *sitter.Node, src []byte) string {
	if name := n.ChildByFieldName("name"); name != nil {
		return name.Content(src)
	}
	for d := n.ChildByFieldName("declarator"); d != nil; {
		inner := d.ChildByFieldName("declarator")
		if inner == nil {
			s := d.Content(src)
			return s[strings.LastIndex(s, ":")+1:]
		}
		d = inner
	}
	return ""
}

// tokens splits C-like source into identifiers, numbers, literals and
// operators, without comments and spaces.
func tokens(src []byte) [][]byte {
	var out [][]byte
	for i := 0; i < len(src); {
		ch := src[i]
		start := i
		switch {
		case ch == ' ' || ch == '\t' || ch == '\n' || ch == '\r' || ch == '\f' || ch == '\v':
			i++
			continue
		case ch == '/' && i+1 < len(src) && src[i+1] == '/':
			for i < len(src) && src[i] != '\n' {
				i++
			}
			continue
		case ch == '/' && i+1 < len(src) && src[i+1] == '*':
			i += 2
			for i < len(src) && !(src[i] == '*' && i+1 < len(src) && src[i+1] == '/') {
				i++
			}
			i = min(i+2, len(src))
			continue
		case ch == '"' || ch == '\'' || ch == '`':
			i = literalEnd(src, i)
		case isWord(ch):
			for i < len(src) && (isWord(src[i]) || src[i] == '.' && isDigit(ch)) {
				i++
			}
		default:
			i += operatorLen(src[i:])
		}
		out = append(out, src[start:i])
	}
	return out
}

// literalEnd is the index after the literal that starts at i, or i+1 when it
// is not closed: the quote is then a token of its own.
func literalEnd(src []byte, i int) int {
	quote := src[i]
	for j := i + 1; j < len(src); j++ {
		switch {
		case src[j] == quote:
			return j + 1
		case src[j] == '\\' && quote != '`':
			j++
		case src[j] == '\n' && quote != '`':
			return i + 1
		}
	}
	return i + 1
}

func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func isWord(c byte) bool {
	return c == '_' || isDigit(c) || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func operatorLen(s []byte) int {
	if len(s) >= 3 {
		switch string(s[:3]) {
		case "<<=", ">>=":
			return 3
		}
	}
	if len(s) >= 2 {
		switch string(s[:2]) {
		case "->", "++", "--", "<<", ">>", "<=", ">=", "==", "!=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "&&", "||", "::", ":=", "<-":
			return 2
		}
	}
	return 1
}

// runsOf hashes every run of tokens: FNV-1a over the tokens, each closed by a
// zero byte, folded to 32 bits.
func runsOf(t [][]byte) map[uint32]struct{} {
	out := make(map[uint32]struct{}, len(t))
	for i := 0; i+runLength <= len(t); i++ {
		h := uint64(14695981039346656037)
		for _, tok := range t[i : i+runLength] {
			for _, b := range tok {
				h = (h ^ uint64(b)) * 1099511628211
			}
			h *= 1099511628211 // the zero byte
		}
		out[uint32(h>>32)^uint32(h)] = struct{}{} //nolint:gosec // folding, on purpose
	}
	return out
}
