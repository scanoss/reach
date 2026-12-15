// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

// let and each: a card reads the values it bound as data (package literal).
// let names a part of a bound value by a path, each reports one finding per
// entry of a map or list, and the rule's metadata takes the values typed.
// A card without these keys is matched and filled as before.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/literal"
)

const (
	keyLet  = "let"
	keyEach = "each"
	// exprSuffix after a metadata variable asks for its source text.
	exprSuffix = ".expr"
)

var (
	eachKeys    = setOf("in", "key", "value")
	valueVarRx  = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	valuePathRx = regexp.MustCompile(`^[A-Za-z_]\w*(\.[\w-]+)*$`)
	valueRefRx  = regexp.MustCompile(`\$([A-Za-z_]\w*)(\.expr\b)?`)
)

// valuePath is a variable followed by the keys or list indexes to follow.
type valuePath []string

// letVar is one let entry: the first of its paths that exists is its value.
type letVar struct {
	name  string
	paths []valuePath
}

// valueSpec is the let and each of a card.
type valueSpec struct {
	each     bool
	in       []valuePath
	key, val string
	let      []letVar
	vars     map[string]bool // the variables let and each define
}

// loadValueSpec reads the let and each keys of card c; nil when it has neither.
func loadValueSpec(c *OMap) (*valueSpec, error) {
	if !c.Has(keyLet) && !c.Has(keyEach) {
		return nil, nil
	}
	vs := &valueSpec{vars: map[string]bool{}}
	if e, has := c.Get(keyEach); has {
		m, ok := e.(*OMap)
		if !ok {
			return nil, fmt.Errorf("each is not a mapping")
		}
		if unk := unknownKeys(m, eachKeys); len(unk) > 0 {
			return nil, fmt.Errorf("unknown keys in each %v", unk)
		}
		paths, err := valuePaths(m.GetOr("in"))
		if err != nil {
			return nil, fmt.Errorf("each.in: %w", err)
		}
		vs.each, vs.in = true, paths
		for _, k := range []string{"key", "value"} {
			v, has := m.Get(k)
			if !has {
				continue
			}
			name, _ := v.(string)
			if !valueVarRx.MatchString(name) {
				return nil, fmt.Errorf("each.%s %s is not a variable name", k, pyRepr(v))
			}
			vs.vars[name] = true
			if k == "key" {
				vs.key = name
			} else {
				vs.val = name
			}
		}
	}
	if l, has := c.Get(keyLet); has {
		m, ok := l.(*OMap)
		if !ok {
			return nil, fmt.Errorf("let is not a mapping")
		}
		for i, k := range m.Keys {
			name, _ := k.(string)
			if !valueVarRx.MatchString(name) {
				return nil, fmt.Errorf("let %s is not a variable name", pyRepr(k))
			}
			paths, err := valuePaths(m.Vals[i])
			if err != nil {
				return nil, fmt.Errorf("let %s: %w", name, err)
			}
			vs.let = append(vs.let, letVar{name: name, paths: paths})
			vs.vars[name] = true
		}
	}
	return vs, nil
}

// valuePaths reads a path or a non-empty list of paths.
func valuePaths(v any) ([]valuePath, error) {
	var out []valuePath
	for _, x := range asList(v) {
		s, _ := x.(string)
		if !valuePathRx.MatchString(s) {
			return nil, fmt.Errorf("%s is not a path (VAR or VAR.key.key)", pyRepr(x))
		}
		out = append(out, strings.Split(s, "."))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no path")
	}
	return out, nil
}

// cell is a variable's value: a literal read as data, else its source text.
type cell struct {
	v    any
	lit  bool
	expr string
}

func cellOf(v any) cell {
	switch x := v.(type) {
	case literal.Expr:
		return cell{expr: string(x)}
	case literal.Name:
		return cell{expr: string(x)}
	}
	return cell{v: v, lit: true}
}

// has: the cell holds a value, as data or as text.
func (c cell) has() bool { return c.lit && c.v != nil || c.expr != "" }

// valueScope reads the values bound at one call.
type valueScope struct {
	lang     string
	bindings []graphfrag.GraphFragmentValueBinding
	caller   string
	line     int
	bound    map[string]string
	cells    map[string]cell
}

// read is text, written at the call, as a cell: parsed as a literal, its
// names resolved to the literals they were last assigned.
func (x *valueScope) read(text string) cell {
	text = strings.TrimSpace(text)
	v, ok := literal.ParseAt(x.lang, text, x.lineOf(text))
	if !ok {
		return cell{expr: text}
	}
	return cellOf(literal.Resolve(v, bindingResolver(x.bindings, x.lang, x.caller, x.line)))
}

// lineOf is the line text starts on: inside the first literal argument
// recorded from the call's line on that holds it, else the call's line.
func (x *valueScope) lineOf(text string) int {
	if !strings.Contains(text, "\n") {
		return x.line
	}
	best := -1
	for i := range x.bindings {
		b := &x.bindings[i]
		if b.Name != "" || b.Line < x.line || (best >= 0 && b.Line >= best) {
			continue
		}
		if at := strings.Index(b.Text, text); at >= 0 {
			best = b.Line + strings.Count(b.Text[:at], "\n")
		}
	}
	if best < 0 {
		return x.line
	}
	return best
}

// lookup is the cell of a variable: one let or each defined, else the bound
// variable's text read as a value.
func (x *valueScope) lookup(name string) (cell, bool) {
	if c, ok := x.cells[name]; ok {
		return c, true
	}
	text, ok := x.bound[name]
	if !ok || text == "" || text == pyNone {
		return cell{}, false
	}
	c := x.read(text)
	x.cells[name] = c
	return c, true
}

// follow is the cell at path, ok when every key of it exists.
func (x *valueScope) follow(p valuePath) (cell, bool) {
	c, ok := x.lookup(p[0])
	for _, key := range p[1:] {
		if !ok || !c.lit {
			return cell{}, false
		}
		var v any
		if v, ok = literal.Get(c.v, key); ok {
			c = cellOf(v)
		}
	}
	return c, ok
}

// first is the first of paths that exists and holds a value.
func (x *valueScope) first(paths []valuePath) (cell, bool) {
	for _, p := range paths {
		if c, ok := x.follow(p); ok && c.has() {
			return c, true
		}
	}
	return cell{}, false
}

// valueRow is one finding of a card: the cells of its variables and, for an
// entry of each, the entry's line.
type valueRow struct {
	cells map[string]cell
	line  int
}

// rows evaluates the card at scope x: one row per entry of each.in when it is
// a map or list with entries, else one row.
func (vs *valueSpec) rows(x *valueScope) []valueRow {
	base := x.cells
	one := func(key *cell, val *literal.Entry) valueRow {
		x.cells = make(map[string]cell, len(base)+len(vs.vars))
		for k, c := range base {
			x.cells[k] = c
		}
		row := valueRow{cells: x.cells}
		if val != nil {
			row.line = val.Line
			if key != nil && vs.key != "" {
				x.cells[vs.key] = *key
			}
			if vs.val != "" {
				x.cells[vs.val] = cellOf(val.Value)
			}
		}
		for _, l := range vs.let {
			if c, ok := x.first(l.paths); ok {
				x.cells[l.name] = c
			} else {
				delete(x.cells, l.name)
			}
		}
		return row
	}
	var out []valueRow
	if vs.each {
		if in, ok := x.first(vs.in); ok && in.lit {
			switch entries := in.v.(type) {
			case literal.Map:
				for i := range entries {
					out = append(out, one(&cell{v: entries[i].Key, lit: true}, &entries[i]))
				}
			case literal.List:
				for i := range entries {
					out = append(out, one(nil, &entries[i]))
				}
			}
		}
	}
	if len(out) == 0 {
		// No let or each variable of an entry leaks into the single row.
		for name := range vs.vars {
			delete(base, name)
		}
		out = append(out, one(nil, nil))
	}
	x.cells = base
	return out
}

// reads: metadata template s takes a let or each variable, or a source text.
func (vs *valueSpec) reads(s string) bool {
	for _, m := range valueRefRx.FindAllStringSubmatch(s, -1) {
		if vs.vars[m[1]] || m[2] != "" {
			return true
		}
	}
	return false
}

// fill is the metadata of one row: a field that takes a let or each variable
// ($VAR) holds its value typed, one that asks for the source ($VAR.expr) the
// text of a variable that is not a literal, and a field whose variable has no
// value is left out. Every other field is as filled already holds it.
func (vs *valueSpec) fill(tmpl, filled *OMap, x *valueScope, row valueRow) *OMap {
	out := &OMap{}
	saved := x.cells
	x.cells = row.cells
	defer func() { x.cells = saved }()
	for i, k := range tmpl.Keys {
		s, isStr := tmpl.Vals[i].(string)
		if !isStr || !vs.reads(s) {
			if v, ok := filled.Get(pyStr(k)); ok {
				out.Set(k, v)
			}
			continue
		}
		if m := valueRefRx.FindStringSubmatch(s); m != nil && m[0] == s {
			c, ok := x.lookup(m[1])
			switch {
			case !ok:
			case m[2] != "":
				if !c.lit && c.expr != "" {
					out.Set(k, c.expr)
				}
			case c.lit && c.v != nil && c.v != any(""):
				out.Set(k, literal.Plain(c.v))
			}
			continue
		}
		complete := true
		res := valueRefRx.ReplaceAllStringFunc(s, func(ref string) string {
			m := valueRefRx.FindStringSubmatch(ref)
			c, ok := x.lookup(m[1])
			switch {
			case !ok:
			case m[2] != "":
				if !c.lit && c.expr != "" {
					return c.expr
				}
			case !vs.vars[m[1]]:
				return trimQuotes(x.bound[m[1]])
			case c.lit:
				switch v := c.v.(type) {
				case string:
					return v
				case literal.Number:
					return string(v)
				case bool:
					return strconv.FormatBool(v)
				}
			}
			complete = false
			return ref
		})
		if complete && res != "" {
			out.Set(k, res)
		}
	}
	return out
}

// splatCells reads the keyword arguments card c binds and the call does not
// write from a literal the call unpacks (`f(**OPTS)`): the cells of their
// variables.
func splatCells(c *Card, s *Site, x *valueScope) {
	if c == nil || c.Match == nil || s == nil || !s.Python {
		return
	}
	args, _ := c.Match.GetOr("args").(*OMap)
	if args == nil {
		return
	}
	var splats []cell
	for _, i := range s.ParamOrder {
		if p := s.Params[i]; p != nil && p.Keyword == "" {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(p.writtenText()), "**"); ok {
				if sc := x.read(rest); sc.lit {
					splats = append(splats, sc)
				}
			}
		}
	}
	if len(splats) == 0 {
		return
	}
	for i, k := range args.Keys {
		pat, _ := args.Vals[i].(*OMap)
		ks, _ := k.(string)
		if pat == nil || ks == "" {
			continue
		}
		name, _ := pat.GetOr("bind").(string)
		name = strings.TrimLeft(name, "$")
		if _, kw, both := strings.Cut(ks, "|"); both {
			ks = kw
		}
		if _, bound := x.bound[name]; bound || name == "" {
			continue
		}
		for _, sc := range splats {
			if v, ok := literal.Get(sc.v, ks); ok {
				x.cells[name] = cellOf(v)
			}
		}
	}
}

// expandValues replaces each finding of a card with let or each by the
// findings of its rows, their metadata filled with the values read.
func expandValues(found []*Finding, frag *FragmentJSON, lang string) []*Finding {
	some := false
	for _, f := range found {
		some = some || f.vals != nil
	}
	if !some {
		return found
	}
	out := make([]*Finding, 0, len(found))
	for _, f := range found {
		if f.vals == nil {
			out = append(out, f)
			continue
		}
		x := &valueScope{
			lang: lang, bindings: frag.ValueBindings[f.File], caller: f.Caller, line: f.Line,
			bound: f.bound, cells: map[string]cell{},
		}
		splatCells(f.valCard, f.valSite, x)
		for _, row := range f.vals.rows(x) {
			g := *f
			g.Metadata = f.vals.fill(f.valTmpl, f.Metadata, x, row)
			if row.line > 0 && row.line != f.Line {
				g.Line, g.LineOK = row.line, true
				g.Col, g.ColOK, g.EndCol, g.EndLine = 0, false, 0, 0
			}
			out = append(out, &g)
		}
	}
	return out
}

// moduleKeySuffix ends the key of a module's top-level code.
const moduleKeySuffix = ".<module>"

// bindingResolver resolves a name used at line of function caller: the last
// assignment before line in that function, else the module's last top-level
// assignment (before line when the use is itself at top level).
func bindingResolver(bindings []graphfrag.GraphFragmentValueBinding, lang, caller string, line int) literal.Resolver {
	if len(bindings) == 0 {
		return nil
	}
	atTop := strings.HasSuffix(caller, moduleKeySuffix)
	return func(name string) (any, bool) {
		var local, top *graphfrag.GraphFragmentValueBinding
		for i := range bindings {
			b := &bindings[i]
			if b.Name != name {
				continue
			}
			switch {
			case b.CallerKey == caller && b.Line <= line:
				if local == nil || b.Line >= local.Line {
					local = b
				}
			case strings.HasSuffix(b.CallerKey, moduleKeySuffix) && !atTop:
				if top == nil || b.Line >= top.Line {
					top = b
				}
			}
		}
		if local == nil {
			local = top
		}
		if local == nil {
			return nil, false
		}
		return literal.ParseAt(lang, local.Text, local.Line)
	}
}
