// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"testing"
)

// An invented pipeline library whose stage method calls the function passed
// to it, by position or as action=.
const pythonCallbackKB = `schema_version: "2"
ecosystem: python
library: {name: acme, coordinates: [acme], version_range: ">=1.0"}
contracts:
  - {method: acme.Pipeline.<init>, arity: 1, return: {type: acme.Pipeline, confidence: high}}
  - {method: acme.Pipeline, arity: 1, return: {type: acme.Pipeline, confidence: high}}
  - method: acme.Pipeline.stage
    arity: 2
    return: {type: acme.Pipeline, confidence: high}
    parameters:
      - {index: 0, role: callback}
      - {index: 1, name: action, role: callback}
hierarchy:
  acme.Pipeline: [builtins.object]
  builtins.object: []
`

const pythonCallbackSrc = `from acme import Pipeline


def fetch(state):
    return {}


def store(state):
    return None


def keyed(state):
    return None


def other(state):
    return None


def build():
    p = Pipeline(dict)
    p.stage("fetch", fetch)
    p.stage(store)
    p.stage("keyed", action=keyed, retry=3)
    p.unknown("other", other)


def untyped(q):
    q.stage("other", other)
`

// A call typed to a contract with a callback parameter reaches the function
// passed there; an untyped receiver or an undeclared method reaches nothing.
func TestBuilder_PythonContractCallbacks(t *testing.T) {
	withPythonKB(t, pythonCallbackKB)
	for _, flow := range []bool{true, false} {
		builder := NewBuilderForEcosystem("python", NewPythonParser(WithFlowReturns(flow)))
		builder.SetTypeResolver(NewPythonTypeResolverChain())
		graph, err := builder.BuildFromDirectories([]PackageDir{{Dir: writePythonTree(t, map[string]string{"app/__init__.py": "", "app/m.py": pythonCallbackSrc}), ImportPath: "probe"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		for fn, want := range map[string][]string{
			"probe.app.m.fetch": {"probe.app.m.build"},
			"probe.app.m.store": {"probe.app.m.build"},
			"probe.app.m.keyed": {"probe.app.m.build"},
			"probe.app.m.other": nil,
		} {
			if !flow {
				want = nil // read with the flow data only
			}
			if got := graph.Callers[fn]; !slices.Equal(got, want) {
				t.Errorf("flow=%v: callers of %s = %v, want %v", flow, fn, got, want)
			}
		}
	}
}
