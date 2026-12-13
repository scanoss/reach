// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

func TestRubyPublicKey(t *testing.T) {
	tests := []struct {
		name     string
		target   string
		receiver string
		want     string
	}{
		{"subdir class call", "app::controllers.(Codec::Parser).parse_raw#1", "", "(Codec::Parser).parse_raw"},
		{"root class call", "(Codec::Parser).parse_raw#1", "", "(Codec::Parser).parse_raw"},
		{"local receiver in subdir", "app::controllers.handle_body#1", "WebFrame::Router", "(WebFrame::Router).handle_body"},
		{"local receiver at root", "handle_body#1", "WebFrame::Router", "(WebFrame::Router).handle_body"},
		{"untyped call", "app::controllers.helper#0", "", ""},
		{"constructor call", "app::services.(Codec::Parser).new#1", "", "(Codec::Parser).new"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := rubyPublicKey(tc.target, tc.receiver); got != tc.want {
				t.Errorf("rubyPublicKey(%q, %q) = %q, want %q", tc.target, tc.receiver, got, tc.want)
			}
		})
	}
}
