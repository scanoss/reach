// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/scanoss/reach/callgraph/contracts"
)

// A cross-file flow passes a call its contract declares as returning an
// argument, and enters a function its contract declares as a callback through
// the argument that follows it. The returned role is read at match time; the
// callback role is an edge of the graph the fragment was built from.
func TestCrossFlowContractRoles(t *testing.T) {
	dir := filepath.Join("testdata", "contract_roles")
	for _, c := range []struct {
		lang, fragment string
		installed      bool
		want           []string
	}{
		{"python", "fragment.json", true, []string{"app.py:20", "app.py:24"}},
		{"python", "fragment.json", false, []string{"app.py:24"}},
		{"python", "fragment-without-contracts.json", false, []string{}},
		{"javascript", "fragment.json", true, []string{"app.js:7"}},
		{"javascript", "fragment.json", false, []string{}},
	} {
		t.Run(fmt.Sprintf("%s/%s/contracts=%v", c.lang, c.fragment, c.installed), func(t *testing.T) {
			if c.installed {
				contracts.SetSource(os.DirFS(filepath.Join(dir, "contracts")))
			}
			t.Cleanup(func() { contracts.SetSource(nil) })
			flow := testFlow{from: "{call: acme.client.make}", to: "{call: [acme.shell.run]}"}
			if c.lang == "javascript" {
				flow = testFlow{from: "{call: [client.make]}", to: "{call: [shell.run]}"}
			}
			found := flowFragment(t, filepath.Join(dir, c.lang, c.fragment), c.lang, flow)
			got := []string{}
			for _, f := range found {
				got = append(got, fmt.Sprintf("%s:%d", f.File, f.Line))
			}
			slices.Sort(got)
			if !slices.Equal(got, c.want) {
				t.Errorf("findings %v, want %v", got, c.want)
			}
		})
	}
}
