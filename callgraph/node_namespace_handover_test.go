// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// lodash builds its namespace inside runInContext: a function `lodash` whose
// static members it assigns one by one (`lodash.trim = trim`), then passes to
// its own mixin and returns. A function object handed to a call is a
// namespace, not a bag of callbacks: the call does not call its members, so
// handing it over reaches none of them (node-21 drew an edge to every lodash
// function from runInContext, and `require('lodash')` read every advisory of
// lodash reachable). A plain object with written members handed to a call
// keeps the edge (`opts.createConnection = tlsConnect; http.request(opts)`),
// and a member the caller does call is still reached through the namespace.
func TestNodeValueFlow_NamespaceFunctionHandedOver(t *testing.T) {
	t.Parallel()
	runNodeFlowCases(t, []nodeFlowCase{
		{
			name: "a function object's static members",
			files: map[string]string{
				"lodash.js": `function runInContext() {
  function lodash(value) { return value; }
  function trim(s) { return s; }
  function merge(a, b) { return a; }
  function mixin(object, source) { return object; }
  lodash.trim = trim;
  lodash.merge = merge;
  mixin(lodash, {});
  return lodash;
}
var _ = runInContext();
module.exports = _;
`,
				"app.js": "var _ = require('./lodash');\nfunction handler(a, b) { return _.merge(a, b); }\n",
			},
			want: []string{"app/app.handler -> app/lodash.merge"},
			not:  []string{"app/lodash.runInContext -> app/lodash.trim", "app/lodash.runInContext -> app/lodash.merge"},
		},
		{
			name: "a plain object's written members",
			files: map[string]string{
				"m.js": `const http = require('http');
function tlsConnect() { return 1; }
function open(url) {
  const opts = {};
  opts.createConnection = tlsConnect;
  return http.request(url, opts);
}
`,
			},
			want: []string{"app/m.open -> app/m.tlsConnect"},
		},
	})
}
