// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// The shapes express builds its application with (graph-algo-node-19): an
// object named by a chain of assignments, functions written into it through
// a computed key, and the application function a mixin copies them into.
func TestNodeValueFlow_DynamicMembers(t *testing.T) {
	t.Parallel()
	runNodeFlowCases(t, []nodeFlowCase{
		{
			name: "this in a method of an object named by a chain of assignments",
			files: map[string]string{"m.js": `var app = exports = module.exports = {};
app.lazyrouter = function lazyrouter() { return 1; };
app.use = function use(fn) { this.lazyrouter(); return this; };
`},
			want: []string{"app/m.use -> app/m.lazyrouter"},
		},
		{
			name: "this in a function written through a computed key",
			files: map[string]string{"m.js": `var methods = require('methods');
var app = {};
app.lazyrouter = function lazyrouter() { return 1; };
methods.forEach(function (method) {
  app[method] = function (path) { this.lazyrouter(); return this; };
});
`},
			want: []string{"app/m.<anonymous>@5:17 -> app/m.lazyrouter"},
		},
		{
			name: "a member no write names reads the computed write of that object only",
			files: map[string]string{"m.js": `var methods = require('methods');
var app = {};
var other = {};
app.use = function use() { return 1; };
methods.forEach(function (method) {
  app[method] = function (path) { return 2; };
});
app['post'] = function onlyPost() { return 3; };
function viaGet() { return app.get('/'); }
function viaUse() { return app.use(); }
function viaOther() { return other.get('/'); }
`},
			want: []string{"app/m.viaGet -> app/m.<anonymous>@6:17"},
			not: []string{
				"app/m.viaGet -> app/m.onlyPost",
				"app/m.viaUse -> app/m.<anonymous>@6:17",
				"app/m.viaOther -> app/m.<anonymous>@6:17",
			},
		},
		{
			name: "a member of the target of a mixin is a member of its source",
			files: map[string]string{
				"proto.js": `var app = exports = module.exports = {};
app.handle = function handle(req, res) { return 1; };
`,
				"m.js": `var mixin = require('merge-descriptors');
var proto = require('./proto');
function createApplication() {
  var app = function (req, res, next) { app.handle(req, res, next); };
  mixin(app, proto, false);
  return app;
}
function viaAssign() { var o = {}; Object.assign(o, proto); return o.handle(); }
function notMixed() { var o = {}; notAMixin(o, proto); return o.handle(); }
`},
			want: []string{"app/m.app -> app/proto.handle", "app/m.viaAssign -> app/proto.handle"},
			not:  []string{"app/m.notMixed -> app/proto.handle"},
		},
	})
}

// A package lists what calling its default export returns with the members
// a mixin copies into it and, under [*], what a computed write sets
// (express's `express().get(..)`).
func TestNodePackageExports_DynamicMembers(t *testing.T) {
	t.Parallel()
	graph := buildNodePackage(t, "web", map[string]string{
		"package.json": `{"name": "web", "version": "1.0.0", "main": "index.js"}`,
		"index.js": `var mixin = require('merge-descriptors');
var proto = require('./application');
exports = module.exports = createApplication;
function createApplication() {
  var app = function (req, res, next) { app.handle(req, res, next); };
  mixin(app, proto, false);
  return app;
}
`,
		"application.js": `var methods = require('methods');
var app = exports = module.exports = {};
app.handle = function handle(req, res) { return 1; };
app.use = function use(fn) { return this; };
methods.forEach(function (method) {
  app[method] = function (path) { return this; };
});
`,
	})
	for public, decl := range map[string]string{
		"web.(default()).use":    "web/application.use",
		"web.(default()).handle": "web/application.handle",
		"web.(default()).[*]":    "web/application.<anonymous>@6:17",
	} {
		if got := graph.NodePackageExports[public]; got != decl {
			t.Errorf("exports[%s] = %q, want %q", public, got, decl)
		}
	}
}
