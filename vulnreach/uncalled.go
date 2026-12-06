// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

// ReasonOnlyFromUncalledCode is an advisory the application reaches only
// from functions its entry points never call: a route exists, but no known
// entry point leads to it. Unknown, not unreachable: a decorator, reflection
// or a callback the graph does not see may still call that code.
const ReasonOnlyFromUncalledCode = "only_from_uncalled_code"

// uncalledCode returns the application's functions no run executes: what
// graphfrag.LiveFunctions, the liveness the crypto export shares, leaves out.
// That is dead code (functions the producer judged dead_if_uncalled) and what
// only dead code calls; an uncalled function the producer kept live (a
// callback, a decorated handler, a method a base type may dispatch to) may
// run. Nil when it cannot tell: the fragment records no entry kinds or no
// dead-code judgement (before graph-fragment-1.41), or names no entry point
// (a library, whose every public function is an entry).
func uncalledCode(doc *gf.GraphFragmentExport) map[string]bool {
	if doc == nil {
		return nil
	}
	frag := doc.ToFragment(gf.ComponentKey{})
	live, ok := gf.LiveFunctions(&frag)
	if !ok {
		return nil
	}
	uncalled := map[string]bool{}
	for _, f := range doc.Functions {
		if !live[f.Key] {
			uncalled[f.Key] = true
		}
	}
	return uncalled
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
