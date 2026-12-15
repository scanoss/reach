// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/graphfrag"
)

// A fragment carries value bindings only when the graph recorded them, by
// file path relative to the root, the same in both encodings.
func TestBuildValueBindings(t *testing.T) {
	dir := t.TempDir()
	src := "ARGS = ['-y']\n\ndef run():\n    ARGS.append('x')\n"
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	want := map[string][]graphfrag.GraphFragmentValueBinding{"app.py": {
		{Name: "ARGS", Line: 1, Col: 8, Text: "['-y']"},
		{Kind: callgraph.ValueScope, Line: 3, FuncStart: 3, FuncEnd: 4},
		{Name: "ARGS", Kind: callgraph.ValueMutated, Line: 4, Col: 5, FuncStart: 3, FuncEnd: 4},
	}}
	for _, tc := range []struct {
		recorded bool
		want     map[string][]graphfrag.GraphFragmentValueBinding
	}{{false, nil}, {true, want}} {
		parser := callgraph.NewParserForEcosystem(EcosystemPython, callgraph.WithValueBindings(tc.recorded))
		graph, err := callgraph.NewBuilderForEcosystem(EcosystemPython, parser).BuildFromDirectories([]callgraph.PackageDir{{Dir: dir}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		in := Input{Graph: graph, Ecosystem: EcosystemPython, ProjectRoot: dir}
		if got := Build(in).ValueBindings; len(got) != len(tc.want) || (tc.recorded && !reflect.DeepEqual(got, tc.want)) {
			t.Errorf("recorded=%v: Build value bindings = %+v, want %+v", tc.recorded, got, tc.want)
		}
		var compact bytes.Buffer
		if err := WriteCompact(&compact, in); err != nil {
			t.Fatal(err)
		}
		var decoded struct {
			ValueBindings map[string][]graphfrag.GraphFragmentValueBinding `json:"value_bindings"`
		}
		if err := json.Unmarshal(compact.Bytes(), &decoded); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(decoded.ValueBindings, tc.want) {
			t.Errorf("recorded=%v: compact value bindings = %+v, want %+v", tc.recorded, decoded.ValueBindings, tc.want)
		}
	}
}
