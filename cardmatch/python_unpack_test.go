// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import "testing"

// An unpacked argument has no position: `**kw` fills keywords, and `*a` an
// unknown number of positions, so neither it nor a positional argument after
// `*a` is read as position i.
func TestPythonUnpackedArgumentsHaveNoPosition(t *testing.T) {
	for name, tc := range map[string]struct {
		args       []string
		positional int
		at0        string
	}{
		"keyword and dict":  {[]string{"model=m", "**kw"}, 0, ""},
		"dict only":         {[]string{"**kw"}, 0, ""},
		"positional, dict":  {[]string{"m", "**kw"}, 1, "m"},
		"list first":        {[]string{"*a", "m"}, 0, ""},
		"positional, list":  {[]string{"m", "*a", "n"}, 1, "m"},
		"plain positionals": {[]string{"m", "n"}, 2, "m"},
	} {
		t.Run(name, func(t *testing.T) {
			keys, texts, positional := pyCallArgs(tc.args)
			if positional != tc.positional {
				t.Fatalf("positional = %d, want %d", positional, tc.positional)
			}
			at0 := ""
			for i, k := range keys {
				if k == 0 {
					at0 = texts[i]
				}
			}
			if at0 != tc.at0 {
				t.Fatalf("position 0 = %q, want %q", at0, tc.at0)
			}
			params := make([]Param, len(tc.args))
			for i, a := range tc.args {
				params[i] = Param{ArgumentExpression: a}
				if kw, value, ok := splitKeyword(a); ok {
					params[i] = Param{Keyword: kw, ArgumentExpression: value}
				}
			}
			m, _, positional := pyParamMap(&CallSiteJSON{Parameters: params}, nil)
			if positional != tc.positional {
				t.Fatalf("fragment positional = %d, want %d", positional, tc.positional)
			}
			got := ""
			if p := m[0]; p != nil {
				got = p.ArgumentExpression
			}
			if got != tc.at0 {
				t.Fatalf("fragment position 0 = %q, want %q", got, tc.at0)
			}
		})
	}
}
