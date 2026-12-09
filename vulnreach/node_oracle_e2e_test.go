// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import "testing"

// Three library shapes an executable oracle (package tests run against the
// installed library, coverage compared with reach's verdict) found read
// unreachable while the tests ran the function. Each test below is the
// minimal shape, with a control that must stay unreachable.

// An HTTP client whose package "exports" sends `require` to a bundle (which
// a build skips as built output) and `default` to its sources, and whose
// default export is a bound method of an instance (axios's createInstance:
// `bind(Core.prototype.request, context)`). The bundle's exports named
// nothing, so a call of the client joined nothing.
func TestNodeSourceBoundDefaultExportBehindABundle(t *testing.T) {
	lib := map[string]string{
		"package.json": `{"name": "httplib", "version": "1.0.0", "type": "module", "main": "./dist/node/httplib.cjs",
  "exports": {".": {"require": "./dist/node/httplib.cjs", "default": "./index.js"}}}`,
		"dist/node/httplib.cjs": "'use strict';\nmodule.exports = function bundled() {};\n",
		"index.js":              "import client from './lib/client.js';\nexport default client;\n",
		"lib/client.js": `import Core from './core.js';
function bind(fn, thisArg) { return function wrap() { return fn.apply(thisArg, arguments); }; }
function createInstance(config) {
  const context = new Core(config);
  return bind(Core.prototype.request, context);
}
const client = createInstance({});
export default client;
`,
		"lib/core.js": `export default class Core {
  constructor(config) { this.config = config; }
  request(config) { return send(config); }
}
function send(config) { return config; }
`,
	}
	for _, app := range []string{
		"const client = require('httplib');\nclient({ url: 'https://example.test' });\n",
		"import client from 'httplib';\nclient({ url: 'https://example.test' });\n",
	} {
		file := "index.js"
		if app[0] == 'i' {
			file = "index.mjs"
		}
		if v := nodeSourceVerdict(t, copyFiles(lib), map[string]string{file: app}, "httplib/lib/core.send"); v.Verdict != Reachable {
			t.Errorf("%s: verdict = %s (%s), want reachable", file, v.Verdict, v.Reason)
		}
	}
}

// A function a library stores on an object it is given and calls back from
// a closure (mysql2's enableCompression: `conn._handle = handle` and
// `new Parser((p) => conn._handle(p))`). The object comes from the caller,
// so no argument named what its member holds.
func TestNodeSourceParameterMemberWrittenAndCalled(t *testing.T) {
	lib := func(called string) map[string]string {
		return map[string]string{
			"lib/parser.js": "class Parser { constructor(cb) { this.cb = cb; } execute(b) { this.cb(b); } }\nmodule.exports = Parser;\n",
			"lib/conn.js": `const Parser = require('./parser');
function handle(p) { return sink(p); }
function sink(p) { return p; }
function enable(conn) {
  conn._handle = handle;
  conn.parser = new Parser((p) => { conn.` + called + `(p); });
}
module.exports = { enable };
`,
		}
	}
	app := map[string]string{"index.js": "const c = {};\nrequire('httplib/lib/conn').enable(c);\nc.parser.execute(Buffer.alloc(8));\n"}
	if v := nodeSourceVerdict(t, lib("_handle"), copyFiles(app), "httplib/lib/conn.sink"); v.Verdict != Reachable {
		t.Errorf("written member: verdict = %s (%s), want reachable", v.Verdict, v.Reason)
	}
	// A member the function never writes holds nothing it knows.
	if v := nodeSourceVerdict(t, lib("_other"), copyFiles(app), "httplib/lib/conn.sink"); v.Verdict != Unreachable {
		t.Errorf("unwritten member: verdict = %s (%s), want unreachable", v.Verdict, v.Reason)
	}
}

// A deep module that exports a function under another name than its own
// (`exports.path = function makePathPattern`), loaded by its path. The
// module requires no relative module, so the library's exports never listed
// it, and the call of `.path` joined nothing.
func TestNodeSourceRenamedExportOfADeepModule(t *testing.T) {
	lib := func() map[string]string {
		return map[string]string{
			"index.js": "const patterns = require('./lib/patterns');\nmodule.exports = function guard(p) { return patterns.path(p); };\n",
			"lib/patterns.js": `exports.path = function makePathPattern(pattern) { return new RegExp(pattern); };
exports.agent = function makeAgentPattern(agent) { return agent; };
`,
		}
	}
	if v := nodeSourceVerdict(t, lib(), map[string]string{"index.js": "require('httplib/lib/patterns').path('/a');\n"}, "httplib/lib/patterns.makePathPattern"); v.Verdict != Reachable {
		t.Errorf("path: verdict = %s (%s), want reachable", v.Verdict, v.Reason)
	}
	if v := nodeSourceVerdict(t, lib(), map[string]string{"index.js": "require('httplib/lib/patterns').agent('bot');\n"}, "httplib/lib/patterns.makePathPattern"); v.Verdict != Unreachable {
		t.Errorf("agent: verdict = %s (%s), want unreachable", v.Verdict, v.Reason)
	}
}

func copyFiles(files map[string]string) map[string]string {
	out := make(map[string]string, len(files))
	for k, v := range files {
		out[k] = v
	}
	return out
}
