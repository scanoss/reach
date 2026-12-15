// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"github.com/scanoss/reach/cardmatch/internal/jspat"
	"github.com/scanoss/reach/literal"
)

// partKeys give, by language, the text a pattern of that language binds a
// variable to for a value written as text.
var partKeys = map[string]func(string) string{literal.JavaScript: nodePartKey}

// nodePartKey is text as a JavaScript pattern renders what it binds.
func nodePartKey(text string) string {
	if nodes := jspat.ParseConcreteArgsCasts(text, true); len(nodes) == 1 {
		return nodes[0].Text
	}
	return text
}
