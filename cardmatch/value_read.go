// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"

	"github.com/scanoss/reach/internal/literalcore"
	"github.com/scanoss/reach/literal"
)

// callValues are the variables a card bound at one call, each read as data
// the first time it is looked up.
type callValues struct {
	arguments *callArguments
	lang      string // the language whose literals the graph reads, "" for none
	// texts are the variables' values as the call writes them.
	texts map[string]string
	// groups are the variables whose text is the value itself, not source.
	groups map[string]bool
	// read are the variables read so far, and the keyword arguments the call
	// unpacks from a literal.
	read map[string]cell
}

func (v *callValues) lookup(name string) (cell, bool) {
	if c, ok := v.read[name]; ok {
		return c, true
	}
	text, ok := v.texts[name]
	if !ok || text == "" || text == pyNone {
		return cell{}, false
	}
	c := cell{value: text, literal: true}
	if !v.groups[name] {
		c = v.parse(text)
	}
	v.read[name] = c
	return c, true
}

// parse is text written at the call as data: what the graph read the
// argument as, else a scalar every language writes the same way. Anything
// else stays as written.
func (v *callValues) parse(text string) cell {
	text = strings.TrimSpace(text)
	if value, ok := v.arguments.value(text); ok {
		return cellOf(value)
	}
	if value, ok := v.scalar(text); ok {
		return cellOf(value)
	}
	return cell{source: text}
}

// scalar reads a quoted string, a number or a boolean.
func (v *callValues) scalar(text string) (any, bool) {
	if v.lang == "" {
		return literal.ParseAt("", text, 0, 0)
	}
	return literalcore.Scalar(text)
}
