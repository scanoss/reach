// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import "testing"

// Only a whole string literal is a string: an expression that starts with one
// is not.
func TestWholeStringLiteral(t *testing.T) {
	for text, want := range map[string]bool{
		`"gpt-4o"`:             true,
		` "a" `:                true,
		`"a\"b"`:               true,
		`""`:                   true,
		`"""doc"""`:            true,
		`"a" if v else "b"`:    false,
		`"x".strip()`:          false,
		`"AES/" + mode`:        false,
		`"a" "b"`:              true,
		`"a" + b`:              false,
		`init_chat_model("x")`: false,
		`name`:                 false,
		`"`:                    false,
	} {
		if got := wholeStringLiteral(text); got != want {
			t.Errorf("wholeStringLiteral(%s) = %v, want %v", text, got, want)
		}
	}
}

// A bound value loses its quotes only when it is one whole string literal.
func TestTrimQuotes(t *testing.T) {
	for in, want := range map[string]string{
		`"gpt-4o"`:          `gpt-4o`,
		`"""doc"""`:         `doc`,
		`gpt-4o`:            `gpt-4o`,
		`"a" if v else "b"`: `"a" if v else "b"`,
		`cfg.model??"x"`:    `cfg.model??"x"`,
		`"a" "b"`:           `ab`,
	} {
		if got := trimQuotes(in); got != want {
			t.Errorf("trimQuotes(%s) = %s, want %s", in, got, want)
		}
	}
}
