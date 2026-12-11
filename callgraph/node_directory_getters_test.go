// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// body-parser 1.0–1.11 defines one export per file of lib/types, inside a
// loop over the directory, with a getter that requires the file
// (body-parser/index.js:31-51 in 1.9.0):
//
//	fs.readdirSync(parsersDir).forEach(function onfilename(filename) {
//	  var loc = path.resolve(parsersDir, filename)
//	  var name = path.basename(filename, '.js')
//	  function load() { return mod = require(loc) }
//	  Object.defineProperty(exports, name, { get: load })
//	})
//
// Each export is the module of the file it is named after. node-21 read no
// export there, and `bodyParser.json()` reached nothing (GHSA-27r3-jxmh-p828
// read unreachable on every JSON body).
func TestNodePackageExports_DirectoryGetters(t *testing.T) {
	t.Parallel()
	index := `var deprecate = require('depd')('acme');
var fs = require('fs');
var path = require('path');
exports = module.exports = deprecate.function(acme, 'acme: use the parsers');
var parsersDir = path.join(__dirname, 'lib', 'types');
fs.readdirSync(parsersDir).forEach(function onfilename(filename) {
  if (!/\.js$/.test(filename)) return;
  var loc = path.resolve(parsersDir, filename);
  var mod;
  var name = path.basename(filename, '.js');
  function load() {
    if (mod) { return mod; }
    return mod = require(loc);
  }
  Object.defineProperty(exports, name, { configurable: true, enumerable: true, get: load });
});
function acme(options) { var _json = exports.json(options); return function acme(req) { return _json(req); }; }
`
	graph := buildNodePackage(t, "acme", map[string]string{
		"package.json":       `{"name":"acme","main":"index.js"}`,
		"index.js":           index,
		"lib/read.js":        "module.exports = function read(req) { return req; };\n",
		"lib/types/json.js":  "var read = require('../read');\nmodule.exports = function json(options) { return function jsonParser(req) { return read(req); }; };\n",
		"lib/types/text.js":  "module.exports = function text(options) { return function textParser(req) { return req; }; };\n",
		"lib/types/notes.md": "not a parser\n",
	})
	for public, want := range map[string]string{
		"acme.json":              "acme/lib/types/json.json",
		"acme.text":              "acme/lib/types/text.text",
		"acme.(json()).<result>": "acme/lib/types/json.jsonParser",
	} {
		if got := graph.NodePackageExports[public]; got != want {
			t.Errorf("exports[%q] = %q, want %q", public, got, want)
		}
	}
	if _, ok := graph.NodePackageExports["acme.notes"]; ok {
		t.Errorf("a file the loop skips (.md) is no export")
	}
	if !hasEdge(graph, [2]string{"acme/index.acme", "acme/lib/types/json.json"}) || hasEdge(graph, [2]string{"acme/index.acme", "acme/lib/types/text.text"}) {
		t.Errorf("exports.json(..) should reach json and only json; callers of json: %v", graph.Callers["acme/lib/types/json.json"])
	}
}

// A directory loop that does not read the file a getter's name says (`require`
// of something else, a name that is not the file's base name) defines nothing
// the build can name: it stays no export rather than a guess.
func TestNodePackageExports_DirectoryGettersOtherShapes(t *testing.T) {
	t.Parallel()
	graph := buildNodePackage(t, "acme", map[string]string{
		"package.json": `{"name":"acme","main":"index.js"}`,
		"index.js": `var fs = require('fs');
var path = require('path');
var dir = path.join(__dirname, 'lib');
fs.readdirSync(dir).forEach(function (filename) {
  var name = filename.toUpperCase();
  Object.defineProperty(exports, name, { get: function () { return require(path.join(dir, filename)); } });
});
`,
		"lib/json.js": "module.exports = function json() {};\n",
	})
	for public := range graph.NodePackageExports {
		if public == "acme.json" || public == "acme.JSON" {
			t.Errorf("exports[%q] listed for a name that is not the file's base name", public)
		}
	}
}
