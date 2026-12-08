// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "strings"

// goReceiverSpelling wraps resolve for a Go component. A Go call names its
// receiver's type as the caller wrote it, and Go lets the two spellings call
// each other's methods: on an addressable value, `var p T; p.M()` is
// `(&p).M()` and runs the method of *T; through a pointer, `q.N()` runs the
// method of T. The producer keys the first call (T).M while the dependency
// declares (*T).M, so the edge joined nothing and the target read
// unreachable although the application calls it (edwards25519 GO-2026-4503:
// `var p Point; p.MultiScalarMult(...)`). The builder respells such calls
// inside one graph; across components only the stitch sees both sides, so it
// retries a typed call that finds no target under the other spelling. Go
// allows a method of either spelling on one type name only once, so the
// retry names the same method, never another one.
func goReceiverSpelling(resolve edgeResolver) edgeResolver {
	return func(e callEdge) edgeTargets {
		targets := resolve(e)
		if len(targets.nodes) > 0 || e.internal {
			return targets
		}
		flipped, ok := flipGoReceiverPointer(e.target)
		if !ok {
			return targets
		}
		retry := e
		retry.target = flipped
		retry.targetCanonicalSignature = ""
		return resolve(retry)
	}
}

// flipGoReceiverPointer turns `pkg.(T).M` into `pkg.(*T).M` and back. A key
// with no receiver type is not a method call.
func flipGoReceiverPointer(key string) (string, bool) {
	open := strings.Index(key, ".(")
	if open < 0 {
		return "", false
	}
	rest := key[open+2:]
	closeIdx := strings.Index(rest, ").")
	if closeIdx <= 0 {
		return "", false
	}
	typ := rest[:closeIdx]
	if strings.HasPrefix(typ, "*") {
		typ = typ[1:]
	} else {
		typ = "*" + typ
	}
	if typ == "" || typ == "*" {
		return "", false
	}
	return key[:open+2] + typ + rest[closeIdx:], true
}
