// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package jsstring

import "testing"

func TestDecode(t *testing.T) {
	for _, tc := range []struct {
		text, want string
		ok         bool
	}{
		{`'it\'s'`, "it's", true},
		{`"a\/b"`, "a/b", true},
		{`'\u{41}\x42'`, "AB", true},
		{`'😀'`, "\U0001F600", true},
		{"`cost \\${x}`", "cost ${x}", true},
		{"`a${b}`", "", false},
		{`'\101'`, "", false},
		{`'\uDE00'`, "", false},
		{`'a' + 'b'`, "", false},
	} {
		if got, ok := Decode(tc.text); got != tc.want || ok != tc.ok {
			t.Errorf("Decode(%s) = %q, %v; want %q, %v", tc.text, got, ok, tc.want, tc.ok)
		}
	}
}
