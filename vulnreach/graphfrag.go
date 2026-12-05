// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import gf "github.com/scanoss/reach/graphfrag"

// The stitch model, under the names this package's code reads (the same
// types, not copies).
type (
	// ComponentKey is the identity of a component in a stitch.
	ComponentKey = gf.ComponentKey
	// Fragment is the graph fragment of one component.
	Fragment = gf.Fragment
	// Function is a function of a fragment.
	Function = gf.Function
	// CryptoOperation is the annotation type of a fragment; a vulnerable
	// function is one of them (the stored format's crypto_* names stay).
	CryptoOperation = gf.CryptoOperation
)
