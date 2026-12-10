// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package contracts_test

import (
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph/contracts"
)

const flowRolesYAML = `
schema_version: "2"
ecosystem: python
library: {name: acme-roles}
contracts:
  - method: acme.Pipeline.stage
    arity: 2
    return: {type: acme.Pipeline, confidence: high}
    parameters:
      - {index: 0, role: callback}
      - {index: 1, name: action, role: callback}
  - method: acme.text.wrap
    arity: 1
    return: {type: builtins.str, confidence: high}
    parameters:
      - {index: 0, role: returned}
      - {index: 0, role: none}
`

// The returned and callback roles load and are listed by ParametersWithRole.
func TestParametersWithRole(t *testing.T) {
	t.Parallel()
	kb := mustLoad(t, flowRolesYAML)
	stage := kb.ContractsFor("acme.Pipeline.stage", 2)
	if len(stage) != 1 {
		t.Fatalf("stage contracts = %d", len(stage))
	}
	if got := stage[0].ParametersWithRole(contracts.ParameterCallback); len(got) != 2 || got[1].Name != "action" {
		t.Errorf("callback parameters = %+v", got)
	}
	wrap := kb.ContractsFor("acme.text.wrap", 1)
	if got := wrap[0].ParametersWithRole(contracts.ParameterReturned); len(got) != 1 || *got[0].Index != 0 {
		t.Errorf("returned parameters = %+v", got)
	}
	if got := wrap[0].ParametersWithRole(contracts.ParameterCallback); got != nil {
		t.Errorf("wrap callback parameters = %+v, want none", got)
	}
}

// A returned or callback role names its argument and contributes nothing.
func TestFlowRolesValidated(t *testing.T) {
	t.Parallel()
	for _, param := range []string{
		"{role: returned}",
		"{index: 0, role: callback, contributes: {property: keySize, derivation: argument_value}}",
	} {
		yaml := `
schema_version: "2"
ecosystem: python
library: {name: acme-bad}
contracts:
  - method: acme.f
    arity: 1
    return: {type: builtins.str, confidence: high}
    parameters: [` + param + `]
`
		if _, err := contracts.Load([]byte(yaml)); err == nil || !strings.Contains(err.Error(), "names an argument") {
			t.Errorf("%s: err = %v, want a role error", param, err)
		}
	}
}
