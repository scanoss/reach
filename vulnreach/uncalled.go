// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"strings"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

// ReasonOnlyFromUncalledCode is an advisory the application reaches only
// from functions its entry points never call: a route exists, but no known
// entry point leads to it. Unknown, not unreachable: a decorator, reflection
// or a callback the graph does not see may still call that code.
const ReasonOnlyFromUncalledCode = "only_from_uncalled_code"

// uncalledCode returns the application's functions its entry points do not
// reach, over the application's own calls. Nil when it cannot tell: the
// producer recorded no entry kinds, or recognized no entry point (a library,
// whose every public function is an entry).
//
// Called from the start: functions with an entry kind, module and class
// initializers (Python <module>, Java <clinit>, Go init), which run without a
// call, and functions some call passes by name (a callback, a thread target).
func uncalledCode(doc *gf.GraphFragmentExport) map[string]bool {
	if doc == nil || !doc.ScanMetadata.EntryKinds {
		return nil
	}
	byName := map[string][]string{}
	for _, f := range doc.Functions {
		byName[shortName(f.Key)] = append(byName[shortName(f.Key)], f.Key)
	}
	live := map[string]bool{}
	var queue []string
	mark := func(key string) {
		if !live[key] {
			live[key] = true
			queue = append(queue, key)
		}
	}
	entries := 0
	for _, f := range doc.Functions {
		switch {
		case f.EntryKind == gf.RootKindMain || f.EntryKind == gf.RootKindFrameworkEntry:
			entries++
			mark(f.Key)
		case isInitializer(f.Key):
			mark(f.Key)
		}
	}
	if entries == 0 {
		return nil
	}
	referenced := func(call *gf.GraphFragmentCallSite) {
		if call == nil {
			return
		}
		for _, p := range call.Parameters {
			expr := strings.TrimSpace(p.ArgumentExpression)
			for _, key := range byName[expr[strings.LastIndexByte(expr, '.')+1:]] {
				mark(key)
			}
		}
	}
	for i := range doc.ExternalCalls {
		referenced(doc.ExternalCalls[i].EntryCall)
	}
	callees := map[string][]string{}
	for i := range doc.InternalEdges {
		e := &doc.InternalEdges[i]
		callees[e.CallerKey] = append(callees[e.CallerKey], e.CalleeKey)
		referenced(e.EntryCall)
	}
	for len(queue) > 0 {
		key := queue[0]
		queue = queue[1:]
		for _, c := range callees[key] {
			mark(c)
		}
	}
	uncalled := map[string]bool{}
	for _, f := range doc.Functions {
		if !live[f.Key] {
			uncalled[f.Key] = true
		}
	}
	return uncalled
}

// shortName is a function key's own name: deadVerify for
// example.com/app.deadVerify, login for com.example.(App).login#3.
func shortName(key string) string {
	if i := strings.IndexByte(key, '#'); i >= 0 {
		key = key[:i]
	}
	return key[strings.LastIndexByte(key, '.')+1:]
}

func isInitializer(key string) bool {
	switch shortName(key) {
	case "<module>", "<clinit>", "init":
		return true
	}
	return false
}

// onlyFromUncalled reports whether every chain into the advisory's reachable
// targets starts at an uncalled application function. False when a chain
// search was capped (an unlisted chain may start elsewhere) or there is none.
func onlyFromUncalled(uncalled map[string]bool, root appreach.ComponentKey, chains [][]gf.FindingChain, capped bool) bool {
	if len(uncalled) == 0 || capped {
		return false
	}
	n := 0
	for _, cs := range chains {
		for _, c := range cs {
			if len(c.Frames) < 2 {
				continue
			}
			first := c.Frames[0]
			if first.Component != root || !uncalled[first.Signature] {
				return false
			}
			n++
		}
	}
	return n > 0
}
