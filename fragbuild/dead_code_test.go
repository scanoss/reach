// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/callgraph"
	gf "github.com/scanoss/reach/graphfrag"
)

// A fragment records which functions nothing calls are dead code, and the
// liveness a consumer reads from it keeps whatever may still run.
func TestDeadIfUncalledInTheFragment(t *testing.T) {
	dir := t.TempDir()
	src := `import json
import threading


def never_called(s):
    return json.loads(s)


def worker():
    return json.dumps({})


registry = {}


@registry.setdefault
def registered(s):
    return json.loads(s)


class Formatter:
    def format(self, s):
        return json.dumps(s)


def run():
    threading.Thread(target=worker).start()


if __name__ == "__main__":
    run()
`
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	parser := callgraph.NewParserForEcosystem(EcosystemPython)
	graph, err := callgraph.NewBuilderForEcosystem(EcosystemPython, parser).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "app"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := Build(Input{Graph: graph, Ecosystem: EcosystemPython, RootModule: "app", ProjectRoot: dir})
	if !doc.ScanMetadata.DeadIfUncalled {
		t.Fatal("scan_metadata.dead_if_uncalled not recorded")
	}
	dead := map[string]bool{}
	for _, f := range doc.Functions {
		dead[f.Key] = f.DeadIfUncalled
	}
	for fn, want := range map[string]bool{
		"app.app.never_called":       true,
		"app.app.registered":         false, // a decorator registers it with something that calls it
		"app.app.worker":             false, // passed as a thread target
		"app.app.(Formatter).format": false, // an instance method may be dispatched to
		"app.app.run":                false,
	} {
		if got, seen := dead[fn]; !seen || got != want {
			t.Errorf("%s: dead_if_uncalled = %v (seen %v), want %v", fn, got, seen, want)
		}
	}
	live, ok := gf.LiveFunctions(func() *gf.Fragment { f := doc.ToFragment(gf.ComponentKey{Purl: "pkg:generic/app"}); return &f }())
	if !ok || live["app.app.never_called"] || !live["app.app.worker"] || !live["app.app.(Formatter).format"] {
		t.Errorf("live = %v (ok %v)", live, ok)
	}
}
