// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"sort"
	"testing"
)

// A call a flow's sanitizers match ends the trace: the value that passes
// through it reaches the sink, but no finding reports it.
func TestCrossFlowSanitizers(t *testing.T) {
	for _, c := range []struct {
		lang         string
		flow         testFlow
		main, parsed string
	}{
		{"python", testFlow{from: "{call: [acme.client.ask]}", to: "{call: [acme.shell.run]}", sanitizers: "{call: [json.loads]}"},
			"app.py:7[source:5 return:11 call_arg:11 parameter:6 sink:7]", "app.py:7[source:5 return:15 call_arg:15 parameter:6 sink:7]"},
		{"javascript", testFlow{from: "{call: [client.ask]}", to: "{call: [shell.run]}", sanitizers: "{call: [JSON.parse]}"},
			"app.js:5[source:4 return:9 call_arg:9 parameter:4 sink:5]", "app.js:5[source:4 return:13 call_arg:13 parameter:4 sink:5]"},
	} {
		t.Run(c.lang, func(t *testing.T) {
			if got, want := fmt.Sprint(flowsOf(flowFixture(t, "flow_call_source", c.lang, c.flow))), fmt.Sprint([]string{c.main}); got != want {
				t.Errorf("sanitized: %s, want %s", got, want)
			}
			unsanitized := c.flow
			unsanitized.sanitizers = ""
			want := []string{c.main, c.parsed}
			sort.Strings(want)
			if got := flowsOf(flowFixture(t, "flow_call_source", c.lang, unsanitized)); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("unsanitized: %v, want %v", got, want)
			}
		})
	}
}
