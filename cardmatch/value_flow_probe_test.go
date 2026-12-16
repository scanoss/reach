// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
)

// buildFlowFragment writes the fragment of the Python sources under src,
// built with flow trees and, when literals, argument literals.
func buildFlowFragment(t *testing.T, src string, literals bool) string {
	t.Helper()
	parser := callgraph.NewParserForEcosystem("python", callgraph.WithFlowReturns(true), callgraph.WithArgumentLiterals(literals))
	graph, err := callgraph.NewBuilderForEcosystem("python", parser).BuildFromDirectories([]callgraph.PackageDir{{Dir: src}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := fragbuild.WriteCompact(&buf, fragbuild.Input{Graph: graph, Ecosystem: "python", ProjectRoot: src}); err != nil {
		t.Fatal(err)
	}
	raw := buf.Bytes()
	path := filepath.Join(t.TempDir(), "fragment.json")
	if err := os.WriteFile(path, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// Argument literals add no flow and take none away.
func TestArgumentLiteralsKeepCrossFlows(t *testing.T) {
	callback := t.TempDir()
	if err := os.MkdirAll(filepath.Join(callback, "app"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(callback, "app", "main.py"), []byte(`import threading
from acme import client, shell


def work(cmd, mode):
    shell.run(cmd)


def work2(mode, cmd):
    shell.run(cmd)


def go():
    c = client.make()
    t = threading.Thread(target=work, args=(c, "m"))
    t.start()


def go2():
    c = client.make()
    t = threading.Thread(target=work2, args=["m", c])
    t.start()
`), 0o600); err != nil {
		t.Fatal(err)
	}
	flow := testFlow{from: "{call: acme.client.make}", to: "{call: [acme.shell.run]}"}
	t.Logf("fixture: %d flows", len(flowFixture(t, "crossflow_walk", "python", flow)))
	walk, _ := filepath.Abs(filepath.Join("testdata", "crossflow_walk", "python", "src"))
	for _, src := range []string{walk, callback} {
		off := flowsOf(flowFragment(t, buildFlowFragment(t, src, false), "python", flow))
		on := flowsOf(flowFragment(t, buildFlowFragment(t, src, true), "python", flow))
		t.Logf("%s: off %d flows, on %d", src, len(off), len(on))
		if fmt.Sprint(off) != fmt.Sprint(on) {
			t.Errorf("%s: flows changed\n off %q\n on  %q", src, off, on)
		}
	}
}
