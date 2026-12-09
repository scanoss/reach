// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// A variable assigned a value the source says nothing about on one path and
// a known function on another may hold that function: the call through it
// reaches it. express's query middleware (`var queryparse = qs.parse; if
// (typeof options === 'function') queryparse = options`) and body-parser's
// parser cache (`var mod = parsers[name]; .. mod = require('qs'); return
// mod.parse`) called nothing, so qs.parse read unreachable behind them.
func TestNodeValueFlow_AliasKeepsEveryKnownValue(t *testing.T) {
	t.Parallel()
	runNodeFlowCases(t, []nodeFlowCase{
		{
			name: "a parameter on one path",
			files: map[string]string{
				"impl.js": "exports.parse = function parse(s) { return s; };\n",
				"m.js": `var impl = require('./impl');
module.exports = function make(options) {
  var queryparse = impl.parse;
  if (typeof options === 'function') { queryparse = options; }
  return function query(v) { return queryparse(v); };
};
`},
			want: []string{"app/m.query -> app/impl.parse"},
		},
		{
			name: "a cache lookup on one path",
			files: map[string]string{
				"impl.js": "exports.parse = function parse(s) { return s; };\n",
				"m.js": `var cache = Object.create(null);
function parser(name) {
  var mod = cache[name];
  if (mod !== undefined) { return mod.parse; }
  mod = require('./impl');
  cache[name] = mod;
  return mod.parse;
}
function use(body) { var parse = parser('impl'); return parse(body); }
`},
			want: []string{"app/m.use -> app/impl.parse"},
		},
		{
			name: "an unknown value written over every path holds nothing known",
			files: map[string]string{"m.js": `function target() { return 1; }
function other() { return globalThis.x; }
function run() { let f = target; f = other(); return f(); }
`},
			not: []string{"app/m.run -> app/m.target"},
		},
	})
}

// A property defined with a getter a factory builds (`get:
// createParserGetter('urlencoded')`, body-parser 1.x) is the value calling
// that getter returns, read with the string the factory was given: a
// `switch` on it selects one case. Each export lists the one parser it
// loads, and the deprecation wrapper body-parser exports itself through
// (`deprecate.function(bodyParser)`) is the function it wraps.
func TestNodePackageExports_ComputedGetters(t *testing.T) {
	t.Parallel()
	graph := buildNodePackage(t, "acme", map[string]string{
		"package.json": `{"name":"acme","main":"index.js"}`,
		"index.js": `var deprecate = require('depd')('acme');
var parsers = Object.create(null);
exports = module.exports = deprecate.function(acme, 'acme: use the parsers');
Object.defineProperty(exports, 'json', { enumerable: true, get: createParserGetter('json') });
Object.defineProperty(exports, 'form', { enumerable: true, get: createParserGetter('form') });
Object.defineProperty(exports, 'text', { enumerable: true, get: createParserGetter('text') });
function acme(options) { return exports.form(options); }
function createParserGetter(name) { return function get() { return loadParser(name); }; }
function loadParser(parserName) {
  var parser = parsers[parserName];
  if (parser !== undefined) { return parser; }
  switch (parserName) {
    case 'json':
      parser = require('./lib/json');
      break;
    case 'plain':
    case 'text':
      parser = require('./lib/text');
      break;
    case 'form':
      parser = require('./lib/form');
      break;
  }
  return (parsers[parserName] = parser);
}
`,
		"lib/json.js": "module.exports = function json(options) { return function jsonParser(req) { return req; }; };\n",
		"lib/text.js": "module.exports = function text(options) { return function textParser(req) { return req; }; };\n",
		"lib/form.js": "module.exports = function form(options) { return function formParser(req) { return req; }; };\n",
	})
	for public, want := range map[string]string{
		"acme.json":              "acme/lib/json.json",
		"acme.form":              "acme/lib/form.form",
		"acme.text":              "acme/lib/text.text",
		"acme.(form()).<result>": "acme/lib/form.formParser",
		"acme.default":           "acme/index.acme",
	} {
		if got := graph.NodePackageExports[public]; got != want {
			t.Errorf("exports[%q] = %q, want %q", public, got, want)
		}
	}
	if hasEdge(graph, [2]string{"acme/index.<module>", "acme/index.acme"}) {
		t.Errorf("wrapping acme in deprecate.function calls it at load")
	}
	if !hasEdge(graph, [2]string{"acme/index.acme", "acme/lib/form.form"}) || hasEdge(graph, [2]string{"acme/index.acme", "acme/lib/json.json"}) {
		t.Errorf("exports.form(..) should reach form and only form")
	}
}

// Node's own util.deprecate wraps as depd does.
func TestNodePackageExports_UtilDeprecate(t *testing.T) {
	t.Parallel()
	graph := buildNodePackage(t, "acme", map[string]string{
		"package.json": `{"name":"acme","main":"index.js"}`,
		"index.js": `const util = require('util');
function sign(k) { return k; }
module.exports = util.deprecate(sign, 'acme: sign is deprecated');
`,
	})
	if got := graph.NodePackageExports["acme.default"]; got != "acme/index.sign" {
		t.Errorf("exports[acme.default] = %q, want acme/index.sign", got)
	}
	if hasEdge(graph, [2]string{"acme/index.<module>", "acme/index.sign"}) {
		t.Errorf("util.deprecate(sign) calls sign at load")
	}
}

// A package whose entry module is another module of it (`module.exports =
// require('./lib/web')`, express) lists that module's exports under its own
// specifier, and an export whose value is another package's
// (`exports.form = parser.form`) names that package's public path.
func TestNodePackageExports_WholeAndForeignReexports(t *testing.T) {
	t.Parallel()
	graph := buildNodePackage(t, "web", map[string]string{
		"package.json": `{"name":"web"}`,
		"index.js":     "'use strict';\nmodule.exports = require('./lib/web');\n",
		"lib/web.js": `var parser = require('parser');
exports = module.exports = function createApp() { return {}; };
exports.form = parser.form;
exports.query = function query(options) { return function queryMiddleware(req) { return req; }; };
`,
	})
	for public, want := range map[string]string{
		"web.form":               "parser.form",
		"web.query":              "web/lib/web.query",
		"web.(query()).<result>": "web/lib/web.queryMiddleware",
	} {
		if got := graph.NodePackageExports[public]; got != want {
			t.Errorf("exports[%q] = %q, want %q", public, got, want)
		}
	}
}
