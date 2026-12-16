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
	names *callNames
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
	value, ok := v.names.from.parse(v.names.lang, text, line, col)
	if !ok {
		return cell{source: text}
	}
	changed := map[literal.Expr]bool{}
	value = literal.Resolve(value, func(name string) (any, bool) {
		held, ok, maybe := v.names.resolve(name)
		if maybe {
			changed[literal.Expr(name)] = true
			return literal.Expr(name), true
		}
		return held, ok
	})
	if len(changed) > 0 {
		value = unsettled(value, text, changed)
	}
	return cellOf(value)
}

// unsettled is v with each list that holds a changed name, or a list that
// does, read as the expression text: its elements are not known to be those.
func unsettled(v any, text string, changed map[literal.Expr]bool) any {
	var entries []literal.Entry
	switch x := v.(type) {
	case literal.List:
		entries = x
	case literal.Map:
		entries = x
	default:
		return v
	}
	_, isList := v.(literal.List)
	for i := range entries {
		e := &entries[i]
		e.Value = unsettled(e.Value, e.Text, changed)
		if name, isExpr := e.Value.(literal.Expr); isList && isExpr && text != "" && (changed[name] || e.Text != "") {
			changed[literal.Expr(text)] = true
			return literal.Expr(text)
		}
	}
	return v
}
