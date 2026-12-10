// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"testing"
)

// A flow that leaves a function through its return and enters another
// through a parameter names each step: source, return, call_arg, parameter,
// sink, and the call at the sink.
func TestCrossFlowStepKinds(t *testing.T) {
	for _, c := range []struct {
		lang string
		flow testFlow
		want string
	}{
		{"python", testFlow{from: "{call: acme.client.make}", to: "{call: [acme.shell.run]}"}, "[app.py:9[source:5 return:13 call_arg:13 parameter:8 sink:9]] acme.shell.run"},
		{"javascript", testFlow{from: "{call: [client.make]}", to: "{call: [shell.run]}"}, "[app.js:9[source:5 return:13 call_arg:13 parameter:8 sink:9]] shell.run"},
	} {
		t.Run(c.lang, func(t *testing.T) {
			found := flowFixture(t, "crossflow_steps", c.lang, c.flow)
			got := fmt.Sprint(flowsOf(found))
			if len(found) > 0 {
				got += " " + found[0].Flow[len(found[0].Flow)-1].Call
			}
			if got != c.want {
				t.Errorf("flows %s, want %s", got, c.want)
			}
		})
	}
}
