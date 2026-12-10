// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import "testing"

// Three library shapes an executable oracle (package tests run against the
// installed library, coverage compared with reach's verdict) found read
// unreachable while the tests ran the function. Each test below is the
// minimal shape, with a control that must stay unreachable.

// An HTTP client whose package "exports" sends `require` to a bundle and
// `default` to its sources, and whose default export is a bound method of an
// instance (axios's createInstance: `bind(Core.prototype.request, context)`).
// "main" points into dist/, so the client's and the mining service's skip
// patterns read the bundle too (skip.NodeEntryBuiltOutput); the bundle's
// exports name nothing under lib/, so the entry must be the sources. The
// nested manifest and the `export { client as default }` index are axios
// 1.x's own shape.
func TestNodeSourceBoundDefaultExportBehindABundle(t *testing.T) {
	manifests := map[string]string{
		"flat": `{"name": "httplib", "version": "1.0.0", "type": "module", "main": "./dist/node/httplib.cjs",
  "exports": {".": {"require": "./dist/node/httplib.cjs", "default": "./index.js"}}}`,
		"nested": `{"name": "httplib", "version": "1.0.0", "type": "module", "main": "./dist/node/httplib.cjs",
  "exports": {".": {"types": {"require": "./index.d.cts", "default": "./index.d.ts"},
    "browser": {"require": "./dist/browser/httplib.cjs", "default": "./index.js"},
    "default": {"require": "./dist/node/httplib.cjs", "default": "./index.js"}}}}`,
	}
	indexes := map[string]string{
		"export default": "import client from './lib/client.js';\nexport default client;\n",
		"export braces":  "import client from './lib/client.js';\nconst { create } = client;\nexport { client as default, create };\n",
	}
	lib := func(manifest, index string) map[string]string {
		return map[string]string{
			"package.json":             manifest,
			"dist/node/httplib.cjs":    "'use strict';\nfunction bundled() {}\nmodule.exports = bundled;\n",
			"dist/browser/httplib.cjs": "'use strict';\nfunction bundled() {}\nmodule.exports = bundled;\n",
			"index.js":                 index,
			"lib/client.js": `import Core from './core.js';
function bind(fn, thisArg) { return function wrap() { return fn.apply(thisArg, arguments); }; }
function createInstance(config) {
  const context = new Core(config);
  const instance = bind(Core.prototype.request, context);
  instance.create = function create(c) { return createInstance(c); };
  return instance;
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
	}
	apps := map[string]string{
		"index.js":  "const client = require('httplib');\nclient({ url: 'https://example.test' });\n",
		"index.mjs": "import client from 'httplib';\nclient({ url: 'https://example.test' });\n",
	}
	for manifestName, manifest := range manifests {
		for indexName, index := range indexes {
			for file, app := range apps {
				if v := nodeSourceVerdict(t, lib(manifest, index), map[string]string{file: app}, "httplib/lib/core.send"); v.Verdict != Reachable {
					t.Errorf("%s manifest, %s, %s: verdict = %s (%s), want reachable", manifestName, indexName, file, v.Verdict, v.Reason)
				}
			}
		}
	}
	// Loading the client calls nothing that sends.
	control := map[string]string{"index.mjs": "import client from 'httplib';\nexport const c = client;\n"}
	if v := nodeSourceVerdict(t, lib(manifests["nested"], indexes["export braces"]), control, "httplib/lib/core.send"); v.Verdict != Unreachable {
		t.Errorf("import without a call: verdict = %s (%s), want unreachable", v.Verdict, v.Reason)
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
