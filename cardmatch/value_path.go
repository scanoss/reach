// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/scanoss/reach/literal"
)

// cell is a variable's value: data when it is a literal, else its source
// text. value is then what was read of it, so a path can still step into a
// call's arguments.
type cell struct {
	value   any
	literal bool
	source  string
}

func cellOf(v any) cell {
	if literal.IsLiteral(v) {
		return cell{value: v, literal: true}
	}
	return cell{value: v, source: literal.Text(v)}
}

// variables give the cell of a variable by name.
type variables interface {
	lookup(name string) (cell, bool)
}

var (
	valuePathRx  = regexp.MustCompile(`^[A-Za-z_]\w*(\.[\w-]+)*$`)
	pathFormKeys = setOf("var", "string", "regex")
)

// valuePath is a variable followed by the keys, list indexes or call
// arguments to step into. With a condition it holds only for a string
// literal, one that pattern matches from its start when set.
type valuePath struct {
	variable   string
	steps      []string
	stringOnly bool
	pattern    *regexp.Regexp
}

// parsePaths reads a path or a non-empty list of them, in order of preference.
func parsePaths(v any) ([]valuePath, error) {
	var out []valuePath
	for _, item := range asList(v) {
		p, err := parsePath(item)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, errors.New("no path")
	}
	return out, nil
}

// parsePath reads `VAR.key.key`, or the same with a condition:
// {var: <path>, string: true, regex: <re>}.
func parsePath(v any) (valuePath, error) {
	var p valuePath
	text, isText := v.(string)
	if form, isForm := v.(*OMap); isForm {
		if unknown := unknownKeys(form, pathFormKeys); len(unknown) > 0 {
			return p, fmt.Errorf("unknown keys %v", unknown)
		}
		if err := p.parseCondition(form); err != nil {
			return p, err
		}
		text, isText = form.GetOr("var").(string)
	}
	if !isText || !valuePathRx.MatchString(text) {
		return p, fmt.Errorf("%s is not a path (VAR or VAR.key.key)", pyRepr(v))
	}
	parts := strings.Split(text, ".")
	p.variable, p.steps = parts[0], parts[1:]
	return p, nil
}

func (p *valuePath) parseCondition(form *OMap) error {
	if isString, has := form.Get("string"); has {
		if isString != any(true) {
			return fmt.Errorf("string %s, want true", pyRepr(isString))
		}
		p.stringOnly = true
	}
	if rx, has := form.Get("regex"); has {
		text, _ := rx.(string)
		pattern, err := regexp.Compile("^(?:" + text + ")")
		if text == "" || err != nil {
			return fmt.Errorf("regex %s does not compile", pyRepr(rx))
		}
		p.pattern = pattern
		p.stringOnly = true
	}
	return nil
}

// follow is the cell at the path. It is Found when every step exists and the
// condition holds, Maybe when a step may exist in a part that is not known.
func (p valuePath) follow(vars variables) (cell, literal.Presence) {
	at, ok := vars.lookup(p.variable)
	if !ok {
		return cell{}, literal.Missing
	}
	presence := literal.Found
	for _, step := range p.steps {
		next, how := literal.Lookup(at.value, step)
		if how == literal.Missing {
			return cell{}, literal.Missing
		}
		if how == literal.Maybe {
			presence = literal.Maybe
		}
		at = cellOf(next)
	}
	if !p.accepts(at) {
		return cell{}, literal.Missing
	}
	return at, presence
}

func (p valuePath) accepts(c cell) bool {
	if !p.stringOnly {
		return true
	}
	s, isString := c.value.(string)
	return c.literal && isString && (p.pattern == nil || p.pattern.MatchString(s))
}

// firstPath is the cell of the first path that exists, else of the first
// that may. One that exists and is no literal is still the value: its text
// is what a card reports.
func firstPath(paths []valuePath, vars variables) (cell, bool) {
	var maybe *cell
	for _, p := range paths {
		c, how := p.follow(vars)
		if how == literal.Found {
			return c, true
		}
		if how == literal.Maybe && maybe == nil {
			maybe = &c
		}
	}
	if maybe == nil {
		return cell{}, false
	}
	return *maybe, true
}
