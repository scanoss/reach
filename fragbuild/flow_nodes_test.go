// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/scanoss/reach/callgraph"
)

var flowNodeSources = map[string]map[string]string{
	EcosystemPython: {
		"app/__init__.py": "",
		"app/client.py": `import remote


def ask(q):
    r = remote.ask("a", q)
    return r.text


async def ask_async(q):
    return await remote.ask_async(f"{q}!")


def keep(cmd):
    return cmd


def build(parts):
    out = []
    out.append(ask(parts[0]))
    return out
`,
		"app/main.py": `import os
from app.client import ask, keep, build


def run(q):
    cmd = "echo " + ask(q)
    os.system(keep(cmd))
    os.system(" ".join(build([q])))
    remote.Client("main", token=ask(q).strip())
`,
	},
	EcosystemNode: {
		"package.json": `{"name": "app"}`,
		"client.js": `const remote = require("remote");
async function ask(q) {
  const r = await remote.ask({name: "a", query: q});
  return r.items[0].text;
}
function keep(cmd) { return cmd; }
module.exports = { ask, keep };
`,
		"main.js": `const { exec } = require("child_process");
const { ask, keep } = require("./client");
async function run(q) {
  const cmd = ` + "`echo ${await ask(q)}`" + `;
  exec(keep(cmd));
  exec(["ls", (await ask(q)).trim()].join(" "));
}
module.exports = { run };
`,
	},
}

// flowNodesBuild exports the sources of ecosystem, parsed with or without
// WithFlowReturns.
func flowNodesBuild(t *testing.T, ecosystem string, flow bool) (*callgraph.CallGraph, []byte) {
	t.Helper()
	dir := t.TempDir()
	for rel, text := range flowNodeSources[ecosystem] {
		path := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	parser := callgraph.NewParserForEcosystem(ecosystem, callgraph.WithFlowReturns(flow))
	graph, err := callgraph.NewBuilderForEcosystem(ecosystem, parser).BuildFromDirectories([]callgraph.PackageDir{{Dir: dir}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(Build(Input{Graph: graph, Ecosystem: ecosystem, ProjectRoot: dir}))
	if err != nil {
		t.Fatal(err)
	}
	return graph, raw
}

func countFlowNodes(nodes []callgraph.SourceNode) int {
	n := 0
	for i := range nodes {
		if callgraph.FlowOnly(nodes[i].Type) {
			n++
		}
		n += countFlowNodes(nodes[i].SourceNodes)
	}
	return n
}

func graphFlowNodes(g *callgraph.CallGraph) int {
	n := 0
	for _, fn := range g.Functions {
		n += countFlowNodes(fn.ReturnSources)
		for i := range fn.Calls {
			for _, arg := range fn.Calls[i].ArgumentSources {
				n += countFlowNodes(arg)
			}
		}
	}
	return n
}

// valueView is the export without the raw sources a flow reads (call
// anchors, return_sources) and the call columns only flows record.
func valueView(t *testing.T, raw []byte) any {
	t.Helper()
	var doc any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	var strip func(v any) any
	strip = func(v any) any {
		switch x := v.(type) {
		case map[string]any:
			for _, k := range []string{"call_anchors", "return_sources", "col", "exported_at"} {
				delete(x, k)
			}
			for k, c := range x {
				x[k] = strip(c)
			}
		case []any:
			for i := range x {
				x[i] = strip(x[i])
			}
		}
		return v
	}
	return strip(doc)
}

// flowTypesIn lists the flow-only node types anywhere in v.
func flowTypesIn(v any) []string {
	var out []string
	switch x := v.(type) {
	case map[string]any:
		if s, ok := x["type"].(string); ok && callgraph.FlowOnly(s) {
			out = append(out, s)
		}
		for _, c := range x {
			out = append(out, flowTypesIn(c)...)
		}
	case []any:
		for _, c := range x {
			out = append(out, flowTypesIn(c)...)
		}
	}
	return out
}

// Without WithFlowReturns no flow node is built. With it, flow nodes are
// only in the raw sources: every value tree and value is as without it.
func TestFlowNodesStayOutOfValues(t *testing.T) {
	for _, eco := range []string{EcosystemPython, EcosystemNode} {
		t.Run(eco, func(t *testing.T) {
			plain, plainRaw := flowNodesBuild(t, eco, false)
			if n := graphFlowNodes(plain); n != 0 {
				t.Errorf("%d flow nodes without WithFlowReturns, want 0", n)
			}
			flow, flowRaw := flowNodesBuild(t, eco, true)
			if graphFlowNodes(flow) == 0 {
				t.Fatal("no flow nodes with WithFlowReturns: the sources exercise nothing")
			}
			if eco == EcosystemPython {
				if r := flow.Functions["app.client.keep"].ReturnSources; len(r) != 1 || r[0].Type != "FLOW" || r[0].SourceNodes[0].Type != "PARAMETER" {
					t.Errorf("keep returns %+v, want its parameter under one FLOW node", r)
				}
			}
			got := valueView(t, flowRaw)
			if types := flowTypesIn(got); len(types) > 0 {
				t.Errorf("flow node types in value fields: %v", types)
			}
			if want := valueView(t, plainRaw); !reflect.DeepEqual(got, want) {
				g, _ := json.Marshal(got)
				w, _ := json.Marshal(want)
				t.Errorf("value fields differ with flow trees:\n%s\nwant\n%s", g, w)
			}
		})
	}
}
