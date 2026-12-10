// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

const nodeFlowSource = `const store = require("store");
function fetch(key) { return key; }
async function build(name, suffix) {
  const label = "item-" + name;
  const row = await store.get({ label });
  return row.items[0].value + suffix;
}
function run(conn, name) {
  conn.send(` + "`hello ${name}`" + `);
}
module.exports = { fetch, build, run };
`

func parseNodeFlow(t *testing.T, dir string, flow bool) map[string]*FunctionDecl {
	t.Helper()
	analyses, err := NewNodeParser(WithFlowReturns(flow)).ParseDirectory(dir, "app")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*FunctionDecl{}
	for i := range analyses[0].Functions {
		out[analyses[0].Functions[i].ID.Name] = &analyses[0].Functions[i]
	}
	return out
}

func TestNodeFlowSources(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "lib.js"), []byte(nodeFlowSource), 0o600); err != nil {
		t.Fatal(err)
	}
	plain, fns := parseNodeFlow(t, dir, false), parseNodeFlow(t, dir, true)

	// The value sources a walk reads are as without the option.
	for name, fn := range fns {
		got, _ := json.Marshal(ValueSources(fn.ReturnSources))
		want, _ := json.Marshal(plain[name].ReturnSources)
		if string(got) != string(want) {
			t.Errorf("%s: value returns %s, want %s", name, got, want)
		}
	}

	// return key: the parameter, read through its LOCAL.
	r := fns["fetch"].ReturnSources
	if len(r) != 2 || r[1].Type != sourceNodeLocal || r[1].SourceNodes[0].Type != "PARAMETER" {
		t.Errorf("fetch returns %v, want its value source and a LOCAL of the parameter", r)
	}

	// row.items[0].value + suffix, row bound to an awaited call
	// no value walk resolves.
	r = flowOnlySources(fns["build"].ReturnSources)
	if len(r) != 1 || r[0].Type != sourceNodeOperation || len(r[0].SourceNodes) != 2 {
		t.Fatalf("build flow returns %+v, want one OPERATION of two parts", r)
	}
	got := flowShape(&r[0].SourceNodes[0])
	want := []string{sourceNodeMember, sourceNodeMember, sourceNodeMember, sourceNodeLocal, sourceNodeAwait, sourceNodeCall, sourceNodeReceiver}
	if len(got) < len(want) || !reflect.DeepEqual(got[:len(want)], want) {
		t.Errorf("left part %v, want it to start %v", got, want)
	}
	if p := r[0].SourceNodes[1]; p.Type != "PARAMETER" || p.ParameterIndex != 1 {
		t.Errorf("right part %+v, want PARAMETER 1", p)
	}

	// store.get({ label }): an object literal, its field read from a local.
	arg := fns["build"].Calls[0].ArgumentSources[0]
	if arg[0].Type != sourceNodeOperation || arg[0].DeclaredType != "dict" || arg[0].SourceNodes[0].Name != "label" {
		t.Errorf("store.get argument %+v, want a dict OPERATION with field label", arg)
	}

	// conn.send(`...`): the template, then the call's receiver.
	arg = fns["run"].Calls[0].ArgumentSources[0]
	if len(arg) != 2 || arg[0].Type != sourceNodeOperation || arg[1].Type != sourceNodeReceiver || arg[1].SourceNodes[0].Type != "PARAMETER" {
		t.Errorf("conn.send argument %+v, want the template OPERATION and the RECEIVER conn", arg)
	}
}

// flowOnlySources is the nodes ValueSources drops.
func flowOnlySources(nodes []SourceNode) []SourceNode {
	var out []SourceNode
	for _, n := range nodes {
		if FlowOnly(n.Type) {
			out = append(out, n)
		}
	}
	return out
}
