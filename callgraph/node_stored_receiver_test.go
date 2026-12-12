// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

const nodeBrushFixture = `function Brush() {}
function render() { return 1; }
Brush.prototype.paint = render;
`

// A module that declares no functions enters the flow through
// addRequiredModules. Use an empty import path, as in a root scan.
func TestNodeValueFlow_RootNamespace(t *testing.T) {
	t.Parallel()
	g := buildNodeFilesWithKB(t, map[string]string{
		"space.js": "module.exports = {};",
		"tools.js": nodeBrushFixture + `const ns = require('./space');
ns.tools = { Brush };
function Pencil() {}
function sketch() { return 2; }
Pencil.prototype.paint = sketch;
ns.other = { Brush: Pencil };`,
		"index.js": `const ns = require('./space');
require('./tools');
function draw() { const b = new ns.tools.Brush(); return b.paint(); }
function erase() { const b = new ns.other.Brush(); return b.paint(); }`,
	}, nil)
	for caller, target := range map[string]string{"index.draw": "tools.render", "index.erase": "tools.sketch"} {
		for _, callee := range []string{"tools.render", "tools.sketch"} {
			if got := hasEdge(g, [2]string{caller, callee}); got != (target == callee) {
				t.Errorf("%s -> %s = %v, want only %s", caller, callee, got, target)
			}
		}
	}
}

func TestNodeValueFlow_StoredReceiver(t *testing.T) {
	t.Parallel()
	runNodeFlowCases(t, []nodeFlowCase{
		{
			name: "field initialized after a factory call",
			files: map[string]string{
				"tools.js": nodeBrushFixture + `function make() { return { b: null }; }
module.exports = { make, Brush };`,
				"index.js": `const lib = require('./tools');
function draw() { const s = lib.make(); s.b = new lib.Brush(); return s.b.paint(); }
function other() { const s = lib.make(); return s.b.paint(); }
function different() { const s = lib.make(); s.c = new lib.Brush(); return s.b.paint(); }
function before() { const s = lib.make(); s.b.paint(); s.b = new lib.Brush(); }
function shadow() { const s = lib.make(); { const s = lib.make(); s.b = new lib.Brush(); } return s.b.paint(); }
function replaced() { let s = lib.make(); s.b = new lib.Brush(); s = lib.make(); return s.b.paint(); }
function cleared() { const s = lib.make(); s.b = new lib.Brush(); s.b = null; return s.b.paint(); }
function uncertain(p) { const s = lib.make(); s.b = new lib.Brush(); if (p) s.b = p; return s.b.paint(); }
function computed(k) { const s = lib.make(); s.b = new lib.Brush(); s[k] = null; return s.b.paint(); }
function update() { const s = lib.make(); s.b = new lib.Brush(); s.b += 1; return s.b.paint(); }
function removed() { const s = lib.make(); s.b = new lib.Brush(); delete s.b; return s.b.paint(); }`,
			},
			want: []string{"app/index.draw -> app/tools.render"},
			not: []string{
				"app/index.other -> app/tools.render",
				"app/index.different -> app/tools.render",
				"app/index.before -> app/tools.render",
				"app/index.shadow -> app/tools.render",
				"app/index.replaced -> app/tools.render",
				"app/index.cleared -> app/tools.render",
				"app/index.uncertain -> app/tools.render",
				"app/index.computed -> app/tools.render",
				"app/index.update -> app/tools.render",
				"app/index.removed -> app/tools.render",
			},
		},
	})
}
