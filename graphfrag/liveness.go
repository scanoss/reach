// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "strings"

// LiveFunctions returns the functions of an application fragment a run may
// execute, over-approximated: its entry points, every function nothing in
// the fragment calls that the producer did not judge dead code (one invoked
// through a decorator, a callback or a name the graph has no edge for), every
// method the producer did not judge dead (an interface or a base type may
// dispatch to it whoever its recorded callers are), every implicit root (a
// module body the runtime runs on import, even when modules import each
// other), and every function they call. What stays out is dead code and the free functions only dead code
// calls.
//
// ok is false when the fragment cannot tell: it records no entry kinds or no
// dead-code judgement (graph-fragment-1.41), or names no entry point (a
// library, whose every public function is an entry).
func LiveFunctions(frag *Fragment) (live map[string]bool, ok bool) {
	if frag == nil || frag.EntryKinds == nil || frag.DeadIfUncalled == nil {
		return nil, false
	}
	entry := false
	for _, kind := range frag.EntryKinds {
		entry = entry || kind == RootKindMain || kind == RootKindFrameworkEntry
	}
	if !entry {
		return nil, false
	}
	called := make(map[string]bool, len(frag.InternalEdges))
	callees := make(map[string][]string, len(frag.InternalEdges))
	for i := range frag.InternalEdges {
		e := &frag.InternalEdges[i]
		if e.Caller != e.Callee {
			called[e.Callee] = true
		}
		callees[e.Caller] = append(callees[e.Caller], e.Callee)
	}
	live = make(map[string]bool, len(frag.Functions))
	var queue []string
	mark := func(fn string) {
		if !live[fn] {
			live[fn] = true
			queue = append(queue, fn)
		}
	}
	for i := range frag.Functions {
		fn := frag.Functions[i].Signature
		dispatched := frag.Functions[i].DeclaringType != "" || implicitRoot(fn)
		if frag.EntryKinds[fn] != "" || (!frag.DeadIfUncalled[fn] && (!called[fn] || dispatched)) {
			mark(fn)
		}
	}
	for len(queue) > 0 {
		fn := queue[0]
		queue = queue[1:]
		for _, c := range callees[fn] {
			mark(c)
		}
	}
	return live, true
}

// implicitRoot reports a synthetic declaration the runtime runs without a
// call: <module>, <clinit>, <init:...>, <varinit:...>.
func implicitRoot(signature string) bool {
	return strings.HasPrefix(signature, "<") || strings.Contains(signature, ".<")
}
