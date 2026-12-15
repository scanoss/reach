// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/scanoss/reach/literal"
)

// valueRefRx is `$VAR` or `$VAR.expr` in a metadata template: the
// variable's value, or the source text of one that is no literal.
var valueRefRx = regexp.MustCompile(`\$([A-Za-z_]\w*)(\.expr\b)?`)

// valueRef is one reference of a metadata template.
type valueRef struct {
	name string
	expr bool
	// before is the template text between the reference before it and this one.
	before string
}

// fieldTemplate is a metadata template read once: its references, the text
// after the last one, and whether it is one reference and nothing else.
type fieldTemplate struct {
	refs   []valueRef
	after  string
	single bool
}

// fieldTemplates are the templates read so far: cards share many.
var fieldTemplates sync.Map // string -> *fieldTemplate

func templateOf(field string) *fieldTemplate {
	if t, ok := fieldTemplates.Load(field); ok {
		return t.(*fieldTemplate)
	}
	t := &fieldTemplate{}
	rest := 0
	for _, at := range valueRefRx.FindAllStringSubmatchIndex(field, -1) {
		t.refs = append(t.refs, valueRef{name: field[at[2]:at[3]], expr: at[4] >= 0, before: field[rest:at[0]]})
		t.single = at[0] == 0 && at[1] == len(field)
		rest = at[1]
	}
	t.after = field[rest:]
	fieldTemplates.Store(field, t)
	return t
}

// reads reports whether a template takes a variable the spec defines, or a
// source text: only then does the spec fill it.
func (s *valueSpec) reads(t *fieldTemplate) bool {
	for _, ref := range t.refs {
		if s.names[ref.name] || ref.expr {
			return true
		}
	}
	return false
}

// fill is the metadata of one finding. A field that is one reference holds
// the variable's value typed, one that mixes text and references a string,
// and a field whose variable has no value is left out. Every other field is
// as filled already holds it.
func (s *valueSpec) fill(template, filled *OMap, vars variables, texts map[string]string) *OMap {
	out := &OMap{}
	for i, k := range template.Keys {
		field, isText := template.Vals[i].(string)
		if !isText || !strings.Contains(field, "$") || !s.reads(templateOf(field)) {
			if v, ok := filled.Get(pyStr(k)); ok {
				out.Set(k, v)
			}
			continue
		}
		if v, ok := s.fillField(templateOf(field), vars, texts); ok {
			out.Set(k, v)
		}
	}
	return out
}

func (s *valueSpec) fillField(t *fieldTemplate, vars variables, texts map[string]string) (any, bool) {
	if t.single {
		return s.typedValue(t.refs[0], vars)
	}
	var text strings.Builder
	for _, ref := range t.refs {
		part, ok := s.textValue(ref, vars, texts)
		if !ok {
			return nil, false // one reference with no value leaves the field out
		}
		text.WriteString(ref.before)
		text.WriteString(part)
	}
	text.WriteString(t.after)
	return text.String(), text.Len() > 0
}

// written is the source text of a cell that is no literal.
func (c cell) written() (string, bool) {
	return c.source, !c.literal && c.source != ""
}

// typedValue is what a field that is one reference holds: the source text,
// or the value as data when it is a literal that is not empty.
func (s *valueSpec) typedValue(ref valueRef, vars variables) (any, bool) {
	c, ok := vars.lookup(ref.name)
	if !ok {
		return nil, false
	}
	if ref.expr {
		return c.written()
	}
	if !s.names[ref.name] || !c.literal || c.value == nil || c.value == any("") {
		return nil, false
	}
	return literal.Plain(c.value), true
}

// textValue is what a reference among other text reads as: the source text,
// a bound variable as written, or a scalar literal.
func (s *valueSpec) textValue(ref valueRef, vars variables, texts map[string]string) (string, bool) {
	c, ok := vars.lookup(ref.name)
	if !ok {
		return "", false
	}
	if ref.expr {
		return c.written()
	}
	if !s.names[ref.name] {
		return trimQuotes(texts[ref.name]), true
	}
	if !c.literal {
		return "", false
	}
	switch v := c.value.(type) {
	case string:
		return v, true
	case literal.Number:
		return string(v), true
	case bool:
		return strconv.FormatBool(v), true
	default:
		return "", false
	}
}
