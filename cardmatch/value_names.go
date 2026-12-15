// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/literal"
)

// callgraph's kinds of a value binding, as the fragment writes them.
const (
	bindingOuter = "outer"
	bindingScope = "scope"
)

type valueBinding = graphfrag.GraphFragmentValueBinding

// lineSpan is the first and last line of a function or class body; the zero
// span is a module's top-level code.
type lineSpan struct{ start, end int }

func (s lineSpan) holds(line int) bool { return s.start <= line && line <= s.end }

// callNames resolves the names used at one call to the literals they hold,
// from the value bindings of the call's file.
type callNames struct {
	lang     string
	bindings []valueBinding
	line     int
	caller   lineSpan // the innermost function or class body the call is in
}

func newCallNames(lang string, bindings []valueBinding, line int) callNames {
	n := callNames{lang: lang, bindings: bindings, line: line}
	for i := range bindings {
		b := &bindings[i]
		if scope := (lineSpan{b.FuncStart, b.FuncEnd}); b.Kind == bindingScope && scope.holds(line) && scope.start >= n.caller.start {
			n.caller = scope
		}
	}
	return n
}

// resolve is the literal a name holds at the call (a literal.Resolver). It
// is known only when nothing else can have written the name by then: any
// other binding of it (a parameter, a loop variable, an import) is an
// assignment that is no literal.
func (n callNames) resolve(name string) (any, bool) {
	assigned, scope := n.assignments(name)
	if len(assigned) == 0 {
		return nil, false // no scope around the call assigns the name
	}
	written, ok := n.otherWrites(name, scope)
	if !ok {
		return nil, false // a function may assign the module's name at any time
	}
	var held *valueBinding
	if scope == n.caller {
		held = n.lastAssignment(assigned, written, scope) // the call's own scope runs in order
	} else {
		held = n.onlyAssignment(assigned, written, scope) // an outer scope runs at some other time
	}
	if held == nil || held.Text == "" {
		return nil, false // something else may have written it, or it holds no literal
	}
	return literal.ParseAt(n.lang, held.Text, held.Line, held.Col)
}

// assignments are the assignments of name in the innermost scope around the
// call that assigns it, and that scope.
func (n callNames) assignments(name string) ([]*valueBinding, lineSpan) {
	var out []*valueBinding
	scope := lineSpan{start: -1}
	for i := range n.bindings {
		b := &n.bindings[i]
		if b.Name != name || b.Kind != "" {
			continue
		}
		if b.FuncStart != 0 && !(lineSpan{b.FuncStart, b.FuncEnd}).holds(n.line) {
			continue // another function's
		}
		if b.FuncStart > scope.start {
			scope = lineSpan{b.FuncStart, b.FuncEnd}
			out = nil
		}
		if b.FuncStart == scope.start {
			out = append(out, b)
		}
	}
	return out, scope
}

// otherWrites are the writes of name within scope that are no assignment.
// ok is false when a function declares that it writes the module's name:
// it may assign it at any time.
func (n callNames) otherWrites(name string, scope lineSpan) (out []*valueBinding, ok bool) {
	for i := range n.bindings {
		b := &n.bindings[i]
		if b.Name != name || b.Kind == "" || b.Kind == bindingScope {
			continue
		}
		if b.Kind == bindingOuter && scope.start == 0 {
			return nil, false
		}
		if scope.start == 0 || scope.holds(b.Line) {
			out = append(out, b)
		}
	}
	return out, true
}

// loopsAround reports whether b is in a loop that also holds line, so b may
// run before line does again.
func loopsAround(b *valueBinding, line int) bool {
	return b.LoopStart != 0 && b.LoopStart <= line && line <= b.LoopEnd
}

// lastAssignment is the assignment a call reads in its own scope, where
// statements run in order: the last one before it, outside any branch the
// call is not in, with nothing written into it since or later in a loop
// around the call.
func (n callNames) lastAssignment(assigned, written []*valueBinding, scope lineSpan) *valueBinding {
	var last *valueBinding
	for _, b := range assigned {
		if b.Line <= n.line && (last == nil || b.Line >= last.Line) {
			last = b
		}
		if b.Line > n.line && loopsAround(b, n.line) {
			return nil // assigned again before the loop comes back to the call
		}
	}
	if last == nil {
		return nil // assigned only after the call
	}
	if last.BlockEnd != 0 && n.line > last.BlockEnd {
		return nil // assigned in a branch, loop or try the call is outside of
	}
	for _, w := range written {
		switch {
		case w.FuncStart != scope.start:
			return nil // written by a nested function, which may run at any time
		case w.Line >= last.Line && w.Line <= n.line:
			return nil // written into between the assignment and the call
		case loopsAround(w, n.line):
			return nil // written into later in a loop around the call
		}
	}
	return last
}

// onlyAssignment is the assignment a call reads from a scope around its
// own, which runs at some other time: the one assignment of the name,
// outside any branch, that nothing writes into.
func (n callNames) onlyAssignment(assigned, written []*valueBinding, scope lineSpan) *valueBinding {
	if len(assigned) != 1 || len(written) > 0 {
		return nil // assigned more than once, or written into
	}
	only := assigned[0]
	if only.BlockEnd != 0 {
		return nil // assigned in a branch: it may not have run
	}
	if only.Line > n.line && scope.start != 0 {
		return nil // an enclosing function assigns it after defining the call's
	}
	return only
}

// locate is where text starts: inside the first literal argument recorded
// from the call's line on that holds it, else on the call's line.
func (n callNames) locate(text string) (line, col int) {
	found := false
	for i := range n.bindings {
		b := &n.bindings[i]
		if b.Name != "" || b.Kind != "" || b.Line < n.line || (found && b.Line >= line) {
			continue
		}
		offset := strings.Index(b.Text, text)
		if offset < 0 {
			continue
		}
		before := b.Text[:offset]
		found = true
		line = b.Line + strings.Count(before, "\n")
		if newline := strings.LastIndex(before, "\n"); newline >= 0 {
			col = offset - newline
		} else {
			col = b.Col + offset
		}
	}
	if !found {
		return n.line, 0
	}
	return line, col
}
