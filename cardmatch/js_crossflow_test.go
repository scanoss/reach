// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"testing"
)

// JavaScript sinks are call patterns: a function imported by name, alias or
// namespace, or bound by require; the value held in a variable, written in
// the argument, or inside a template, a concatenation or an argv array whose
// earlier arguments the pattern checks. A sanitizer or a pattern the call
// does not meet ends the flow.
func TestFlowCallSinkJavaScript(t *testing.T) {
	got := flowsOf(flowFixture(t, "flow_call_sink", "javascript",
		testFlow{from: "{call: [acme.client.ask]}", to: "{type: [child_process, node:child_process], method: [exec, execSync, spawn]}",
			sanitizers: "{call: [acme-quote.quote]}"},
		testFlow{from: "{call: [acme.client.ask]}", arg: 1,
			to: `{type: [child_process, node:child_process], method: [spawn], args: {0: {regex: '^"(?:ba)?sh"$'}, 1: {regex: '^\[\s*"-c"\s*,'}}}`},
	))
	want := []string{"app.js:13[source:8 return:12 sink:13]", "app.js:17[source:8 return:17 sink:17]", "app.js:22[source:8 return:21 sink:22]",
		"app.js:26[source:8 return:26 sink:26]", "app.js:31[source:8 return:30 sink:31]"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("flow findings\n%v\nwant\n%v", got, want)
	}
}
