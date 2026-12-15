// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"math"
	"testing"
)

func TestResolvePlain(t *testing.T) {
	for input, want := range map[string]any{
		"": nil, "~": nil, "Null": nil, "NULL": nil, "null": nil, "NuLL": "NuLL",
		"YES": true, "On": true, "true": true, "off": false, "False": false, "NO": false, "yEs": "yEs",
		"1.2.3": "1.2.3", "-1.0.0": "-1.0.0", "pkg:gem/foo": "pkg:gem/foo", "β": "β",
		"0x10": int64(16), "0b11": int64(3), "012": int64(10), "+1:05": int64(65),
		".25": 0.25, "-.Inf": math.Inf(-1), "1.2e+3": 1200.0, "1:02.5": 62.5,
	} {
		if got := resolvePlain(input); got != want {
			t.Errorf("%q resolved to %#v, want %#v", input, got, want)
		}
	}
	if n, ok := resolvePlain(".NaN").(float64); !ok || !math.IsNaN(n) {
		t.Error("expected NaN")
	}
}

func TestResolvePlainRejectsTimestamp(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("timestamp accepted")
		}
	}()
	resolvePlain("2026-12-15T01:02:03.4Z")
}
