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
	// maxEachEntries bounds the findings one call expands to: a larger map
	// or list is data, and the card reports once, as for a value it cannot read.
	maxEachEntries = 256
)

var (
	eachKeys     = setOf("in", "key", "value")
	letValueKeys = setOf("var", "string", "regex")
	valueVarRx   = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	valuePathRx  = regexp.MustCompile(`^[A-Za-z_]\w*(\.[\w-]+)*$`)
	valueRefRx   = regexp.MustCompile(`\$([A-Za-z_]\w*)(\.expr\b)?`)
	regexGroupRx = regexp.MustCompile(`\(\?P?<([A-Za-z_]\w*)>`)
	metavarRx    = regexp.MustCompile(`\$([A-Za-z_]\w*)`)
)

// valuePath is a variable followed by the keys, list indexes or call
// arguments to follow. A path with a condition holds only for a string
// literal (isString) that matches rx.
type valuePath struct {
	steps    []string
	isString bool
	rx       *regexp.Regexp
}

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
	groups   map[string]bool // the card's named regex groups: their values are strings
}

// loadValueSpec reads the let and each keys of card c; nil when it has neither.
func loadValueSpec(c *OMap) (*valueSpec, error) {
	if !c.Has(keyLet) && !c.Has(keyEach) {
		return nil, nil
	}
	vs := &valueSpec{vars: map[string]bool{}, groups: map[string]bool{}}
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
	bound := map[string]bool{}
	for i, k := range c.Keys {
		switch ks, _ := k.(string); ks {
		case keyLet, keyEach, "rule", "note", "metadata", "lossy":
		default:
			cardNames(c.Vals[i], bound, vs.groups)
		}
	}
	for _, name := range sortedKeys(vs.vars) {
		if bound[name] || vs.groups[name] {
			return nil, fmt.Errorf("%s names a variable the card already binds: $%s would change meaning", name, name)
		}
	}
	return vs, nil
}

// cardNames collects the variables the patterns under v bind (bind, var,
// bind_method, the metavariables of a pattern) and the named groups of their
// regexes. A site's callee binds no variable.
func cardNames(v any, bound, groups map[string]bool) {
	switch x := v.(type) {
	case *OMap:
		for i, k := range x.Keys {
			ks, _ := k.(string)
			if ks == "callee" {
				continue
			}
			if s, isStr := x.Vals[i].(string); isStr && (ks == "bind" || ks == "var" || ks == "bind_method") {
				bound[strings.TrimLeft(s, "$")] = true
			}
			cardNames(x.Vals[i], bound, groups)
		}
	case []any:
		for _, e := range x {
			cardNames(e, bound, groups)
		}
	case string:
		for _, m := range regexGroupRx.FindAllStringSubmatch(x, -1) {
			groups[m[1]] = true
		}
		for _, m := range metavarRx.FindAllStringSubmatch(x, -1) {
			bound[m[1]] = true
		}
	}
}

// valuePaths reads a path, a path with a condition ({var: <path>, string:
// true, regex: <re>}) or a non-empty list of them.
func valuePaths(v any) ([]valuePath, error) {
	var out []valuePath
	for _, x := range asList(v) {
		p := valuePath{}
		s, isStr := x.(string)
		if m, isMap := x.(*OMap); isMap {
			if unk := unknownKeys(m, letValueKeys); len(unk) > 0 {
				return nil, fmt.Errorf("unknown keys %v", unk)
			}
			s, isStr = m.GetOr("var").(string)
			if str, has := m.Get("string"); has {
				if str != any(true) {
					return nil, fmt.Errorf("string %s, want true", pyRepr(str))
				}
				p.isString = true
			}
			if rx, has := m.Get("regex"); has {
				text, _ := rx.(string)
				re, err := regexp.Compile("^(?:" + text + ")")
				if text == "" || err != nil {
					return nil, fmt.Errorf("regex %s does not compile", pyRepr(rx))
				}
				p.rx, p.isString = re, true
			}
		}
		if !isStr || !valuePathRx.MatchString(s) {
			return nil, fmt.Errorf("%s is not a path (VAR or VAR.key.key)", pyRepr(x))
		}
		p.steps = strings.Split(s, ".")
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no path")
	}
	return out, nil
}

// cell is a variable's value: v as data when it is a literal (lit), else its
// source text; v is then what was read of it (a call can still be followed).
type cell struct {
	v    any
	lit  bool
	expr string
}

func cellOf(v any) cell {
	if literal.IsLiteral(v) {
		return cell{v: v, lit: true}
	}
	return cell{v: v, expr: literal.Text(v)}
}

// valueScope reads the values bound at one call.
type valueScope struct {
	spec     *valueSpec
	lang     string
	bindings []graphfrag.GraphFragmentValueBinding
	// callerStart and callerEnd are the lines of the innermost function or
	// class body the call is in; 0 for a module's top-level code.
	callerStart, callerEnd int
	line                   int
	bound                  map[string]string
	cells                  map[string]cell
}

// read is text, written at the call, as a cell: parsed as a literal, its
// names resolved to the literals they hold.
func (x *valueScope) read(text string) cell {
	text = strings.TrimSpace(text)
	line, col := x.at(text)
	v, ok := literal.ParseAt(x.lang, text, line, col)
	if !ok {
		return cell{expr: text}
	}
	return cellOf(literal.Resolve(v, x.resolve))
}

// at is where text starts: inside the first literal argument recorded from
// the call's line on that holds it, else on the call's line.
func (x *valueScope) at(text string) (line, col int) {
	best := -1
	for i := range x.bindings {
		b := &x.bindings[i]
		if b.Name != "" || b.Kind != "" || b.Line < x.line || (best >= 0 && b.Line >= best) {
			continue
		}
		if at := strings.Index(b.Text, text); at >= 0 {
			before := b.Text[:at]
			best = b.Line + strings.Count(before, "\n")
			if nl := strings.LastIndex(before, "\n"); nl >= 0 {
				col = at - nl
			} else {
				col = b.Col + at
			}
		}
	}
	if best < 0 {
		return x.line, 0
	}
	return best, col
}

// resolve is the literal a name used at the call holds. It is known only
// when nothing else can have written the name by then:
//   - a name the call's own function assigns: the last assignment before the
//     call, when that is a literal, is not in a branch or loop the call is
//     outside of, and nothing wrote into it since or assigns it later in a
//     loop around the call;
//   - a name an enclosing function assigns (a closure variable), and a
//     module's name read from a function: its one assignment, a literal
//     outside any branch, that nothing in the file writes into;
//   - a parameter, a loop variable, an import or any other binding of the
//     name is an assignment that is no literal.
func (x *valueScope) resolve(name string) (any, bool) {
	var scope []*graphfrag.GraphFragmentValueBinding // the writes in the innermost scope that binds the name
	start, end := -1, 0
	for i := range x.bindings {
		b := &x.bindings[i]
		if b.Name != name || b.Kind != "" {
			continue
		}
		if b.FuncStart != 0 && (x.line < b.FuncStart || x.line > b.FuncEnd) {
			continue // another function's
		}
		if b.FuncStart > start {
			start, end, scope = b.FuncStart, b.FuncEnd, nil
		}
		if b.FuncStart == start {
			scope = append(scope, b)
		}
	}
	if len(scope) == 0 {
		return nil, false
	}
	var writes []*graphfrag.GraphFragmentValueBinding // what else writes the name in that scope
	for i := range x.bindings {
		b := &x.bindings[i]
		if b.Name != name || b.Kind == "" || b.Kind == graphfragValueScope || b.Kind == graphfragValueDiscarded {
			continue
		}
		if b.Kind == graphfragValueOuter && start == 0 {
			return nil, false // a function declares the module's name global
		}
		if start == 0 || (b.Line >= start && b.Line <= end) {
			writes = append(writes, b)
		}
	}
	var last *graphfrag.GraphFragmentValueBinding
	if start == x.callerStart && end == x.callerEnd {
		// The call's own scope: statements run in order.
		for _, b := range scope {
			if b.Line <= x.line && (last == nil || b.Line >= last.Line) {
				last = b
			}
			if b.Line > x.line && b.LoopStart != 0 && b.LoopStart <= x.line && x.line <= b.LoopEnd {
				return nil, false // assigned again before the loop comes back to the call
			}
		}
		if last == nil {
			return nil, false
		}
		for _, w := range writes {
			inFunc := w.FuncStart != start // a function of the scope may run at any time
			if inFunc || (w.Line >= last.Line && w.Line <= x.line) || (w.LoopStart != 0 && w.LoopStart <= x.line && x.line <= w.LoopEnd) {
				return nil, false
			}
		}
		if last.BlockEnd != 0 && x.line > last.BlockEnd {
			return nil, false
		}
	} else {
		// Read from a function called at some other time: one assignment, never written.
		if len(scope) != 1 || len(writes) > 0 || scope[0].BlockEnd != 0 || scope[0].Line > x.line && start != 0 {
			return nil, false
		}
		last = scope[0]
	}
	if last.Text == "" {
		return nil, false
	}
	return literal.ParseAt(x.lang, last.Text, last.Line, last.Col)
}

// callgraph.ValueOuter, ValueScope and ValueDiscarded as the fragment writes them.
const (
	graphfragValueOuter     = "outer"
	graphfragValueScope     = "scope"
	graphfragValueDiscarded = "discarded"
)

// lookup is the cell of a variable: one let or each defined, else the bound
// variable's text read as a value. A named regex group is a string.
func (x *valueScope) lookup(name string) (cell, bool) {
	if c, ok := x.cells[name]; ok {
		return c, true
	}
	text, ok := x.bound[name]
	if !ok || text == "" || text == pyNone {
		return cell{}, false
	}
	c := cell{v: text, lit: true}
	if !x.spec.groups[name] {
		c = x.read(text)
	}
	x.cells[name] = c
	return c, true
}

// follow is the cell at path p and how it was found: literal.Found when
// every step of it exists and its condition holds, literal.Maybe when a step
// may exist in a part of a map or list that is not known.
func (x *valueScope) follow(p valuePath) (cell, int) {
	c, ok := x.lookup(p.steps[0])
	if !ok {
		return cell{}, literal.Missing
	}
	how := literal.Found
	for _, key := range p.steps[1:] {
		v, step := literal.Lookup(c.v, key)
		if step == literal.Missing {
			return cell{}, literal.Missing
		}
		if step == literal.Maybe {
			how = literal.Maybe
		}
		c = cellOf(v)
	}
	if p.isString {
		if s, isStr := c.v.(string); !c.lit || !isStr || (p.rx != nil && !p.rx.MatchString(s)) {
			return cell{}, literal.Missing
		}
	}
	return c, how
}

// first is the first of paths that exists, else the first that may. One
// that exists and is no literal is the value: its text is what the card
// reports.
func (x *valueScope) first(paths []valuePath) (cell, bool) {
	var maybe *cell
	for _, p := range paths {
		switch c, how := x.follow(p); {
		case how == literal.Found:
			return c, true
		case how == literal.Maybe && maybe == nil:
			maybe = &c
		}
	}
	if maybe != nil {
		return *maybe, true
	}
	return cell{}, false
}

// valueRow is one finding of a card: the cells of its variables and, for an
// entry of each, the entry.
type valueRow struct {
	cells     map[string]cell
	entry     *EachEntry
	line, col int
}

// EachEntry is the entry of a card's each that a finding reports: its key
// in the map (as written when it is no literal), or its index in the list.
type EachEntry struct {
	Key   string `json:"key,omitempty"`
	Index int    `json:"index"`
}

// rows evaluates the card at scope x. With each: one row per entry of the
// map or list each.in holds, none when that is empty, and one row with no
// entry when it is no literal map or list, or is larger than
// maxEachEntries. Without a key variable, each reads a value that is not a
// list as the one element.
func (vs *valueSpec) rows(x *valueScope) []valueRow {
	base := x.cells
	one := func(key *cell, e *literal.Entry, idx int) valueRow {
		x.cells = make(map[string]cell, len(base)+len(vs.vars))
		for k, c := range base {
			x.cells[k] = c
		}
		row := valueRow{cells: x.cells}
		if e != nil {
			if key != nil && vs.key != "" {
				x.cells[vs.key] = *key
			}
			if vs.val != "" {
				x.cells[vs.val] = cellOf(e.Value)
			}
			if idx >= 0 {
				row.line, row.col, row.entry = e.Line, e.Col, &EachEntry{Index: idx}
				if key != nil {
					if row.entry.Key = key.expr; key.lit {
						row.entry.Key, _ = key.v.(string)
					}
				}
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
	defer func() { x.cells = base }()
	for name := range vs.vars {
		delete(base, name) // none set by splatCells is a let or each variable
	}
	if !vs.each {
		return []valueRow{one(nil, nil, -1)}
	}
	in, ok := x.first(vs.in)
	if !ok {
		return []valueRow{one(nil, nil, -1)}
	}
	var entries []literal.Entry
	isMap := false
	switch v := in.v.(type) {
	case literal.Map:
		if vs.key == "" { // one element
			return []valueRow{one(nil, &literal.Entry{Value: v}, -1)}
		}
		entries, isMap = v, true
	case literal.List:
		entries = v
	default:
		if vs.key == "" {
			return []valueRow{one(nil, &literal.Entry{Value: in.v}, -1)}
		}
		return []valueRow{one(nil, nil, -1)}
	}
	if len(entries) > maxEachEntries {
		return []valueRow{one(nil, nil, -1)}
	}
	out := make([]valueRow, 0, len(entries))
	for i := range entries {
		e := &entries[i]
		switch {
		case e.Spread: // a part that is not known: one entry with its text and no key
			out = append(out, one(nil, e, i))
		case !isMap:
			out = append(out, one(nil, e, i))
		case e.KeyExpr != "":
			out = append(out, one(&cell{expr: e.KeyExpr}, e, i))
		default:
			out = append(out, one(&cell{v: e.Key, lit: true}, e, i))
		}
	}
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
			case vs.vars[m[1]] && c.lit && c.v != nil && c.v != any(""):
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
// findings of its rows, their metadata filled with the values read. Two that
// report the same entry with the same metadata are one.
func expandValues(found []*Finding, frag *FragmentJSON, lang string) []*Finding {
	some := false
	for _, f := range found {
		some = some || f.values != nil
	}
	if !some {
		return found
	}
	out := make([]*Finding, 0, len(found))
	seen := map[string]bool{}
	for _, f := range found {
		if f.values == nil {
			out = append(out, f)
			continue
		}
		x := &valueScope{
			spec: f.values.spec, lang: lang, bindings: frag.ValueBindings[f.File], line: f.Line,
			bound: f.values.bound, cells: map[string]cell{},
		}
		for i := range x.bindings {
			if b := &x.bindings[i]; b.Kind == graphfragValueScope && b.FuncStart <= f.Line && f.Line <= b.FuncEnd && b.FuncStart >= x.callerStart {
				x.callerStart, x.callerEnd = b.FuncStart, b.FuncEnd
			}
		}
		splatCells(f.values.card, f.values.site, x)
		for _, row := range f.values.spec.rows(x) {
			g := *f
			g.values = nil
			g.Metadata = f.values.spec.fill(f.values.tmpl, f.Metadata, x, row)
			if g.Each = row.entry; row.entry != nil {
				// An entry is reported where it is written.
				g.Line, g.LineOK, g.Col, g.ColOK, g.EndCol, g.EndLine = row.line, true, row.col, row.col > 0, 0, 0
			}
			if key := repeatKey(&g); !seen[key] {
				seen[key] = true
				out = append(out, &g)
			}
		}
	}
	return out
}

// The hooks of the shared matcher. Each is a no-op on a card without let or
// each (a nil valueSpec), so the matcher calls them with no condition.

// valueUse is what a finding keeps for expandValues: the card's values, the
// metadata template they fill, the text of every variable the card bound and,
// for a DSL card, the card and the call.
type valueUse struct {
	spec  *valueSpec
	tmpl  *OMap
	bound map[string]string
	card  *Card
	site  *Site
}

// seenKey is a finding's key among those of one fragment: each card of a
// rule that reads values reports what it read, so its key is its own.
func (vs *valueSpec) seenKey(key string, owner any) string {
	if vs == nil {
		return key
	}
	return fmt.Sprintf("%s\x00%p", key, owner)
}

// cardUse is the valueUse of DSL card c matched at s with env.
func (vs *valueSpec) cardUse(c *Card, s *Site, env Env) *valueUse {
	if vs == nil {
		return nil
	}
	return &valueUse{spec: vs, tmpl: c.Metadata, bound: capturedValues(env), card: c, site: s}
}

// entryUse is the valueUse of index entry e (a site or formula card) matched
// at s with the regex groups it captured.
func (vs *valueSpec) entryUse(e *Entry, s *Site, groups fillGroups) *valueUse {
	if vs == nil {
		return nil
	}
	return &valueUse{spec: vs, tmpl: e.Metadata.M, bound: entryBound(e, s, groups)}
}

// entryBound is the text of every variable entry e bound at site s: its
// regex groups and its metavariables' arguments as written.
func entryBound(e *Entry, s *Site, groups fillGroups) map[string]string {
	out := make(map[string]string, len(groups)+len(e.Args))
	for i := range e.Args {
		if a := &e.Args[i]; a.Name != nil && a.Kind == strMetavar {
			if t := argText(a.param(s.Params)); t != nil {
				out[strings.TrimPrefix(*a.Name, "$")] = *t
			}
		}
	}
	for k, v := range groups {
		if v != nil {
			out[strings.TrimPrefix(k, "$")] = *v
		}
	}
	return out
}

// ReadsValueBindings reports whether a card reads values as data (let,
// each): only then is a graph parsed with callgraph.WithValueBindings of use.
func (a *Assets) ReadsValueBindings() bool {
	if a.index != nil {
		for i := range a.index.Entries {
			if a.index.Entries[i].vals != nil {
				return true
			}
		}
	}
	if a.cards != nil {
		for _, c := range a.cards.Cards {
			if c.vals != nil {
				return true
			}
		}
		for _, e := range a.cards.Formula {
			if e.vals != nil {
				return true
			}
		}
	}
	return false
}

// markDiscarded sets ResultDiscarded on the findings whose call the fragment
// lists as one whose result nothing uses (callgraph.ValueDiscarded). A
// fragment built without value bindings lists none.
func markDiscarded(found []*Finding, frag *FragmentJSON) {
	if len(frag.ValueBindings) == 0 {
		return
	}
	type at struct {
		file      string
		line, col int
	}
	discarded := map[at]bool{}
	for file, list := range frag.ValueBindings {
		for i := range list {
			if b := &list[i]; b.Kind == graphfragValueDiscarded {
				discarded[at{file, b.Line, b.Col}] = true
			}
		}
	}
	if len(discarded) == 0 {
		return
	}
	for _, f := range found {
		if f.callLine != 0 && discarded[at{f.File, f.callLine, f.callCol}] {
			f.ResultDiscarded = true
		}
	}
}
