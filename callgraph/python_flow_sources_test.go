// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"testing"
)

const pythonFlowSource = `import store


def fetch(key):
    return key


def build(name, suffix):
    label = "item-" + name
    row = store.get(label)
    return row.value + suffix


async def load(name):
    return await store.read(f"{name}.txt")
`

func parsePythonFlow(t *testing.T, flow bool) map[string]*FunctionDecl {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(pythonFlowSource), 0o600); err != nil {
		t.Fatal(err)
	}
	analyses, err := NewPythonParser(WithFlowReturns(flow)).ParseDirectory(dir, "app")
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]*FunctionDecl{}
	for i := range analyses[0].Functions {
		out[analyses[0].Functions[i].ID.Name] = &analyses[0].Functions[i]
	}
	return out
}

// flowShape is the node types of n, depth first, flow-only kinds and values alike.
func flowShape(n *SourceNode) []string {
	out := []string{n.Type}
	for i := range n.SourceNodes {
		out = append(out, flowShape(&n.SourceNodes[i])...)
	}
	return out
}

func TestPythonFlowSources(t *testing.T) {
	plain := parsePythonFlow(t, false)
	for name, fn := range plain {
		if len(fn.ReturnSources) > 0 {
			t.Errorf("%s: return sources without WithFlowReturns: %+v", name, fn.ReturnSources)
		}
	}
	fns := parsePythonFlow(t, true)

	// A returned parameter is kept under one FLOW node, not retyped.
	if r := fns["fetch"].ReturnSources; len(r) != 1 || r[0].Type != sourceNodeFlow || len(r[0].SourceNodes) != 1 || r[0].SourceNodes[0].Type != "PARAMETER" {
		t.Errorf("fetch returns %+v, want PARAMETER under FLOW", r)
	}

	// row.value + suffix: a concatenation of an attribute of a local and a parameter.
	r := fns["build"].ReturnSources
	if len(r) != 1 || r[0].Type != sourceNodeOperation || len(r[0].SourceNodes) != 2 {
		t.Fatalf("build returns %+v, want one OPERATION of two parts", r)
	}
	member, suffix := r[0].SourceNodes[0], r[0].SourceNodes[1]
	if member.Type != sourceNodeMember || member.SourceNodes[0].Type != sourceNodeLocal || member.SourceNodes[0].Name != "row" {
		t.Errorf("left part %v, want MEMBER of LOCAL row", flowShape(&member))
	}
	if suffix.Type != "PARAMETER" || suffix.ParameterIndex != 1 {
		t.Errorf("right part %+v, want PARAMETER 1", suffix)
	}
	call := member.SourceNodes[0].SourceNodes[0]
	if call.Type != "CALL_RESULT" || call.Location == nil || call.Location.Column != 11 || len(call.SourceNodes) == 0 || call.SourceNodes[0].Type != sourceNodeLocal {
		t.Errorf("row is bound to %+v, want the CALL_RESULT of store.get at column 11 with its local argument", call)
	}

	// await store.read(...): the awaited call result, with its receiver.
	r = fns["load"].ReturnSources
	if len(r) != 1 || r[0].Type != sourceNodeAwait || r[0].SourceNodes[0].Type != "CALL_RESULT" {
		t.Fatalf("load returns %+v, want AWAIT of a CALL_RESULT", r)
	}
	last := r[0].SourceNodes[0].SourceNodes
	if last[len(last)-1].Type != sourceNodeReceiver {
		t.Errorf("awaited call children %v, want its RECEIVER last", flowShape(&r[0].SourceNodes[0]))
	}

	// The value sources of an argument are as without the option.
	got, want := ValueSources(fns["build"].Calls[0].ArgumentSources[0]), ValueSources(plain["build"].Calls[0].ArgumentSources[0])
	if len(got) != len(want) {
		t.Errorf("store.get value sources %+v, want %+v", got, want)
	}
	if args := fns["build"].Calls[0].ArgumentSources[0]; len(args) != len(want)+1 || args[len(args)-1].Type != sourceNodeLocal {
		t.Errorf("store.get argument sources %+v, want the value sources and one LOCAL", args)
	}
}
