// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// ReadNode reads node n of a file's syntax tree, one expression of lang, as
// a value, its entries placed by the line and column they have in the file
// and each list, map and name entry keeping its text.
// ok is false for a language without a reader.
func ReadNode(lang string, n *sitter.Node, src []byte) (v any, ok bool) {
	l := languages[lang]
	if l == nil || n == nil {
		return nil, false
	}
	return l.read(reader{src: src, line: 1, col: 2, texts: true}, n), true
}

// Scalar reads text every language writes the same way: a quoted string
// with no escape in it, a number or a boolean.
func Scalar(text string) (any, bool) {
	text = strings.TrimSpace(text)
	if len(text) >= 2 && text[0] == '\'' && text[len(text)-1] == '\'' && !strings.ContainsAny(text[1:len(text)-1], `\'"`+"\n") {
		return text[1 : len(text)-1], true
	}
	if text == "" || strings.Contains(text, `\`) {
		return nil, false
	}
	return scalar(text)
}
