// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strconv"

	"github.com/scanoss/reach/internal/jsstring"
)

// canonicalNodeStringLiteral rewrites a JavaScript or TypeScript string
// literal ('...', "..." or a template without substitutions) as the double-quoted
// literal of the same value, the spelling every other parser records and the
// scan layer compares selector conditions against. It reports false for
// anything that is not exactly one literal, including a template with a
// ${...} substitution, whose value is not known until run time.
func canonicalNodeStringLiteral(text string) (string, bool) {
	value, ok := jsstring.Decode(text)
	if !ok {
		return "", false
	}
	return strconv.Quote(value), true
}
