// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"cmp"
	"slices"

	sitter "github.com/smacker/go-tree-sitter"
)

// maxHeldVariables bounds the variables of one name a use is resolved
// against: a minified file declares `e` thousands of times.
const maxHeldVariables = 64

// heldVariable is one variable: a name in the scope that declares it.
type heldVariable struct {
	scope *sitter.Node // nil: the file
	// assigned are the writes that give it a value, in source order.
	assigned []*valueWrite
	// written are its uses that may change what it holds.
	written []*valueWrite
	// outer marks a variable an inner scope declares it writes (`global x`).
	outer bool
	// feeds are the variables its values read (`v = [x]`).
	feeds []*heldVariable
}

// heldNames resolves a name read somewhere in a file to the literal it
// holds there. It is the general resolver: the per-language ones are
// expected to move onto it.
type heldNames struct {
	c         *writeCollector
	variables map[string][]*heldVariable
	// valued are the names some variable of which holds a literal.
	valued map[string]bool
	// dynamic marks a file that binds names from text (eval, exec): the
	// names it can bind so resolve to nothing.
	dynamic bool
}

// newHeldNames groups the writes c collected by the variable they write.
func newHeldNames(c *writeCollector, dynamic bool) *heldNames {
	r := &heldNames{c: c, variables: map[string][]*heldVariable{}, valued: map[string]bool{}, dynamic: dynamic}
	for i := range c.writes {
		w := &c.writes[i]
		if w.kind == writeDeclare {
			v := r.declared(w.name, w.scope)
			v.assigned = append(v.assigned, w)
		}
		if w.value != nil {
			r.valued[w.name] = true
		}
	}
	for i := range c.writes {
		w := &c.writes[i]
		switch w.kind {
		case writeDeclare:
		case writeRebindAll:
			for _, v := range r.variables[w.name] {
				v.outer = true
			}
		case writeAssign, writePass, writeUse, writeRebind:
			v := r.lookup(w.name, w.node)
			switch {
			case v == nil:
			case w.kind == writeAssign && r.sameFunction(v, w.node):
				v.assigned = append(v.assigned, w)
			default:
				v.written = append(v.written, w)
			}
		}
	}
	r.feed()
	for _, variables := range r.variables {
		for _, v := range variables {
			slices.SortStableFunc(v.assigned, func(a, b *valueWrite) int { return cmp.Compare(a.start, b.start) })
		}
	}
	return r
}

// feed gives each variable the uses of the variables its value went into:
// a change made through `y`, after `y = [x]`, changes what x holds.
func (r *heldNames) feed() {
	for _, f := range r.c.feeds {
		from, to := r.lookup(f.name, f.node), r.lookup(f.target.Content(r.c.src), f.target)
		switch {
		case from == nil || from == to:
		case to == nil:
			from.outer = true // given to a name that is not followed
		default:
			to.feeds = append(to.feeds, from)
		}
	}
	for changed := true; changed; {
		changed = false
		for _, variables := range r.variables {
			for _, v := range variables {
				for _, from := range v.feeds {
					if v.outer && !from.outer {
						from.outer, changed = true, true
					}
					if n := len(from.written); len(v.written) > 0 {
						from.written = mergeWrites(from.written, v.written)
						changed = changed || len(from.written) != n
					}
				}
			}
		}
	}
}

// mergeWrites is into with the writes of more it does not hold yet.
func mergeWrites(into, more []*valueWrite) []*valueWrite {
	for _, w := range more {
		if !slices.Contains(into, w) {
			into = append(into, w)
		}
	}
	return into
}

// declared is the variable name in scope, made when new.
func (r *heldNames) declared(name string, scope *sitter.Node) *heldVariable {
	if scope != nil && scope.Parent() == nil {
		scope = nil // the root of the file
	}
	for _, v := range r.variables[name] {
		if sameOptionalNode(v.scope, scope) {
			return v
		}
	}
	v := &heldVariable{scope: scope}
	r.variables[name] = append(r.variables[name], v)
	return v
}

// lookup is the variable a use of name at node reads: the one declared in
// the innermost scope around the use.
func (r *heldNames) lookup(name string, at *sitter.Node) *heldVariable {
	variables := r.variables[name]
	if len(variables) > maxHeldVariables {
		return nil
	}
	var best *heldVariable
	for _, v := range variables {
		switch {
		case v.scope == nil:
			if best == nil {
				best = v
			}
		case !nodeRangeWithin(at, v.scope):
		case r.c.syntax.closed[v.scope.Type()] && !sameOptionalNode(r.c.scopeOf(at), v.scope):
		case best == nil || best.scope == nil || nodeRangeWithin(v.scope, best.scope):
			best = v
		}
	}
	return best
}

// sameFunction reports whether node is in the function that declares v,
// not in one nested in it.
func (r *heldNames) sameFunction(v *heldVariable, node *sitter.Node) bool {
	function := v.scope
	if function != nil && !r.c.syntax.scopes[function.Type()] {
		function = r.c.scopeOf(function) // a block's function
	}
	return sameOptionalNode(function, r.c.scopeOf(node))
}

// resolve is the write whose literal name holds where use reads it; nil
// when something else may have written the name by then. holds reports
// whether some variable of that name holds a literal at all.
func (r *heldNames) resolve(name string, use *sitter.Node) (held *valueWrite, holds bool) {
	return r.resolveUntil(name, use, use, use.EndByte())
}

// resolveUntil is resolve for a value that must still hold at byte offset
// until, after the use: the end of the call that reads it. own is the
// argument being read: the one place in it that passes the variable is
// that read itself.
func (r *heldNames) resolveUntil(name string, use, own *sitter.Node, until uint32) (held *valueWrite, holds bool) {
	v := r.lookup(name, use)
	if v == nil || !r.valued[name] {
		return nil, r.valued[name]
	}
	read := r.passedOnce(v, own)
	switch {
	case v.outer || r.dynamic && (v.scope == nil || r.c.syntax.evalNames):
	case r.sameFunction(v, use):
		held = r.lastAssignment(v, use, read, until)
	default:
		held = r.onlyAssignment(v, use, read)
	}
	if held == nil || held.value == nil {
		return nil, true
	}
	return held, true
}

// passedOnce is the one use inside own that passes v's value; nil when
// there are two: each is then a use like any other for the other one.
func (r *heldNames) passedOnce(v *heldVariable, own *sitter.Node) *valueWrite {
	var once *valueWrite
	for _, w := range v.written {
		if w.kind != writePass || !nodeRangeWithin(w.node, own) {
			continue
		}
		if once != nil {
			return nil
		}
		once = w
	}
	return once
}

// changes reports whether use w can change what the variable holds after
// held gave it its value: handing on a value no code can change cannot, and
// neither can read, the read being resolved.
func (r *heldNames) changes(w, held, read *valueWrite) bool {
	if w == read {
		return false
	}
	handsOn := w.kind == writePass || w.kind == writeUse
	return !handsOn || held.value == nil || !r.c.syntax.uses.immutable(held.value)
}

// lastAssignment is the assignment that reaches a use in the variable's own
// function: the last one before it, when it always runs before the use and
// nothing can change the variable in between.
func (r *heldNames) lastAssignment(v *heldVariable, use *sitter.Node, read *valueWrite, until uint32) *valueWrite {
	at := use.StartByte()
	var last *valueWrite
	for _, w := range v.assigned {
		switch {
		case w.end <= at:
			last = w
		case r.loopsAround(w.node, use):
			return nil // a later assignment reaches the use on the next turn
		}
	}
	if last == nil || !r.alwaysBefore(last.node, use) || r.reboundAfter(v, last, at) {
		return nil
	}
	for _, w := range v.written {
		switch {
		case !r.changes(w, last, read):
		case !sameOptionalNode(r.c.scopeOf(w.node), r.c.scopeOf(use)):
			return nil // another function uses it, at any time
		case w.start >= last.start && w.start < until:
			return nil
		case r.loopsAround(w.node, use):
			return nil
		}
	}
	return last
}

// onlyAssignment is the assignment that reaches a use in another function
// than the variable's: its only write, one that always runs.
func (r *heldNames) onlyAssignment(v *heldVariable, use *sitter.Node, read *valueWrite) *valueWrite {
	if len(v.assigned) != 1 {
		return nil
	}
	only := v.assigned[0]
	if slices.ContainsFunc(v.written, func(w *valueWrite) bool { return r.changes(w, only, read) }) {
		return nil
	}
	if r.conditional(only.node) || r.reboundAfter(v, only, uint32(len(r.c.src))) {
		return nil
	}
	if v.scope != nil && only.end > use.StartByte() {
		return nil // an inner function may run before its outer one assigns
	}
	return only
}

// reboundAfter reports whether the file may rebind every name (rebinds)
// after w and before byte offset end. Only a name of the file can be.
func (r *heldNames) reboundAfter(v *heldVariable, w *valueWrite, end uint32) bool {
	if v.scope != nil {
		return false
	}
	for _, at := range r.c.rebinds {
		if at >= w.end && at < end {
			return true
		}
	}
	return false
}

// ancestors calls visit with each node around n inside its function, and
// the child of that node n is under, until visit returns true. It reports
// whether visit did.
func (r *heldNames) ancestors(n *sitter.Node, visit func(parent, child *sitter.Node) bool) bool {
	for p := n.Parent(); p != nil && !r.c.syntax.scopes[p.Type()]; n, p = p, p.Parent() {
		if visit(p, n) {
			return true
		}
	}
	return false
}

// loopsAround reports whether a loop of n's function runs both n and use.
func (r *heldNames) loopsAround(n, use *sitter.Node) bool {
	return r.ancestors(n, func(parent, _ *sitter.Node) bool {
		return r.c.syntax.loops[parent.Type()] && nodeRangeWithin(use, parent)
	})
}

// conditional reports whether n may not run when its function does.
func (r *heldNames) conditional(n *sitter.Node) bool {
	return r.ancestors(n, func(parent, _ *sitter.Node) bool {
		return r.c.syntax.branches[parent.Type()] || r.c.syntax.loops[parent.Type()]
	})
}

// alwaysBefore reports whether n ran whenever use runs: every branch arm
// and loop that holds n holds use too.
func (r *heldNames) alwaysBefore(n, use *sitter.Node) bool {
	return !r.ancestors(n, func(parent, arm *sitter.Node) bool {
		return (r.c.syntax.branches[parent.Type()] || r.c.syntax.loops[parent.Type()]) && !nodeRangeWithin(use, arm)
	})
}
