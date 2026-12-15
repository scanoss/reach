// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"

	"github.com/scanoss/reach/literal"
)

// keyForEach reports one finding per entry of a map or list a card bound.
const keyForEach = "for_each"

// maxForEachEntries bounds the findings one call expands to: a larger map
// or list is data, and the card reports once, as for a value it cannot read.
const maxForEachEntries = 256

var forEachKeys = setOf("in", "key", "value")

// forEach is the for_each of a card: the container to read, and the
// variables that take each entry's key and value ("" when not asked for).
type forEach struct {
	in         []valuePath
	key, value string
}

// ForEachEntry is the entry of a card's for_each that a finding reports: its
// key in the map (as written when it is no literal), or its index in the list.
type ForEachEntry struct {
	Key   string `json:"key,omitempty"`
	Index int    `json:"index"`
}

func parseForEach(v any) (*forEach, error) {
	form, ok := v.(*OMap)
	if !ok {
		return nil, fmt.Errorf("%s is not a mapping", keyForEach)
	}
	if unknown := unknownKeys(form, forEachKeys); len(unknown) > 0 {
		return nil, fmt.Errorf("unknown keys in %s %v", keyForEach, unknown)
	}
	in, err := parsePaths(form.GetOr("in"))
	if err != nil {
		return nil, fmt.Errorf("%s.in: %w", keyForEach, err)
	}
	f := &forEach{in: in}
	if f.key, err = variableName(form, "key"); err != nil {
		return nil, err
	}
	if f.value, err = variableName(form, "value"); err != nil {
		return nil, err
	}
	return f, nil
}

// variableName is the variable for_each names under key, "" when it names none.
func variableName(form *OMap, key string) (string, error) {
	v, has := form.Get(key)
	if !has {
		return "", nil
	}
	name, _ := v.(string)
	if !variableRx.MatchString(name) {
		return "", fmt.Errorf("%s.%s %s is not a variable name", keyForEach, key, pyRepr(v))
	}
	return name, nil
}

// element is one value for_each visits.
type element struct {
	value any
	// key is a map entry's key; nil for a list element and for a part of
	// the container that is not known.
	key *cell
	// entry says which entry of the container it is, written at line and
	// col; nil for a value read as the one element.
	entry     *ForEachEntry
	line, col int
}

// elements returns the values for_each visits at a call: the elements of a
// list, the entries of a map, or the value itself. ok is false when there is
// nothing to visit entry by entry: no value, keys asked for where there is
// no literal map, or more than maxForEachEntries entries.
func (f *forEach) elements(call variables) (list []element, ok bool) {
	in, found := firstPath(f.in, call)
	if !found {
		return nil, false // `in` names nothing bound at this call
	}
	elements, isList := in.value.(literal.List)
	entries, isMap := in.value.(literal.Map)
	switch {
	case isList: // [a, b]: one element each, none with a key
		return listElements(elements)
	case isMap && f.key != "": // {"k": v}: one entry per key
		return mapElements(entries)
	case f.key != "": // keys wanted, but the value is no literal map or list
		return nil, false
	default: // no key variable: the value itself, a map included, is the one element
		return []element{{value: in.value}}, true
	}
}

// listElements are a list's elements, each where it is written.
func listElements(l literal.List) ([]element, bool) {
	if len(l) > maxForEachEntries {
		return nil, false // too large to be configuration
	}
	out := make([]element, 0, len(l))
	for i, e := range l {
		out = append(out, entryElement(i, e))
	}
	return out, true
}

// mapElements are a map's entries, each with its key. A part of the map
// that is not known has none.
func mapElements(m literal.Map) ([]element, bool) {
	if len(m) > maxForEachEntries {
		return nil, false // too large to be configuration
	}
	out := make([]element, 0, len(m))
	for i, e := range m {
		el := entryElement(i, e)
		if !e.Spread { // a spread that did not resolve is a part with no key
			el.key = keyCell(e)
			el.entry.Key = keyText(el.key)
		}
		out = append(out, el)
	}
	return out, true
}

// entryElement is the element of entry e, the i-th of its container.
func entryElement(i int, e literal.Entry) element {
	return element{value: e.Value, entry: &ForEachEntry{Index: i}, line: e.Line, col: e.Col}
}

// keyText is a key as a finding names it: the string, or the text of a
// computed key.
func keyText(key *cell) string {
	if !key.literal {
		return key.source
	}
	text, _ := key.value.(string)
	return text
}

// keyCell is a map entry's key: a string, or the text of a computed key.
func keyCell(e literal.Entry) *cell {
	if e.KeyExpr != "" {
		return &cell{source: e.KeyExpr}
	}
	return &cell{value: e.Key, literal: true}
}

// variables are the variables for_each sets for one element.
func (f *forEach) variables(el element) map[string]cell {
	out := map[string]cell{}
	if el.key != nil && f.key != "" {
		out[f.key] = *el.key
	}
	if f.value != "" {
		out[f.value] = cellOf(el.value)
	}
	return out
}

// valueRow is one finding a card reports at a call: its variables and, for
// an entry of a for_each container, the element.
type valueRow struct {
	vars    variables
	element *element
}

// rows are the findings of a card at one call. With for_each: one per entry
// of the container, none when it is empty, and one that reads no entry when
// there is no container to read.
func (s *valueSpec) rows(call variables) []valueRow {
	if s.forEach == nil {
		return []valueRow{{vars: s.evaluate(nil, call)}} // extract only: one finding at the call
	}
	elements, ok := s.forEach.elements(call)
	if !ok {
		return []valueRow{{vars: s.evaluate(nil, call)}} // nothing to visit: one finding, so the card can report its text
	}
	// One finding per element; an empty container gives none.
	out := make([]valueRow, 0, len(elements))
	for i := range elements {
		out = append(out, valueRow{vars: s.evaluate(s.forEach.variables(elements[i]), call), element: &elements[i]})
	}
	return out
}

// report places finding f on the row's entry, when it has one.
func (r valueRow) report(f *Finding) {
	if r.element == nil || r.element.entry == nil {
		return // read at the call itself: the finding stays there
	}
	f.ForEach = r.element.entry
	f.reportAt(r.element.line, r.element.col)
}

// reportAt moves f to where an entry is written. The column is known only
// when the entry records one, and the call's end no longer applies.
func (f *Finding) reportAt(line, col int) {
	f.Line = line
	f.LineOK = true
	f.Col = col
	f.ColOK = col > 0
	f.EndCol = 0
	f.EndLine = 0
}
