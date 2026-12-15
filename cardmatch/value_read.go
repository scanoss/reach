// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"

	"github.com/scanoss/reach/literal"
)

// callValues are the variables a card bound at one call, each read as data
// the first time it is looked up.
type callValues struct {
	names callNames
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

// parse reads text written at the call as data, its names resolved to the
// literals they hold. Text that is not one expression stays as written.
func (v *callValues) parse(text string) cell {
	text = strings.TrimSpace(text)
	line, col := v.names.locate(text)
	value, ok := literal.ParseAt(v.names.lang, text, line, col)
	if !ok {
		return cell{source: text}
	}
	return cellOf(literal.Resolve(value, v.names.resolve))
}
