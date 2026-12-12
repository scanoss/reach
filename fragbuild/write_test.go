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

func TestWriteCompact_MatchesBuildRoundTrip(t *testing.T) {
	cases := []struct {
		name      string
		ecosystem string
		fileName  string
		src       string
		rootMod   string
	}{
		{
			name:      "node_factory_field_receiver",
			ecosystem: EcosystemNode,
			fileName:  "index.js",
			rootMod:   "demo-pkg",
			src: `
class Renderer {
  render(v) { return v + 1; }
}
function makeRenderer() { return new Renderer(); }
class Widget {
  init() { this.r = makeRenderer(); }
  draw(x) { return this.r.render(x); }
}
module.exports = { Widget };
`,
		},
		{
			name:      "python_basic",
			ecosystem: EcosystemPython,
			fileName:  "app.py",
			rootMod:   "",
			src: `
def helper(x):
    return external_call(x)

def entry(y):
    return helper(y)
`,
		},
		{
			name:      "go_basic",
			ecosystem: EcosystemGo,
			fileName:  "main.go",
			rootMod:   "example.com/demo",
			src: `package demo

import "fmt"

func helper(v string) { fmt.Println(v) }
func Entry(v string) { helper(v) }
`,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, tc.fileName), []byte(tc.src), 0o600); err != nil {
				t.Fatal(err)
			}
			builder := callgraph.NewBuilderForEcosystem(tc.ecosystem, callgraph.NewParserForEcosystem(tc.ecosystem))
			graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: tc.rootMod}}, nil)
			if err != nil {
				t.Fatalf("build graph: %v", err)
			}
			in := Input{
				Graph:       graph,
				Ecosystem:   tc.ecosystem,
				RootModule:  tc.rootMod,
				ProjectRoot: dir,
				ToolName:    "reach-miner",
				ToolVersion: "test",
			}

			var buf bytes.Buffer
			if err := WriteCompact(&buf, in); err != nil {
				t.Fatalf("WriteCompact: %v", err)
			}
			raw := buf.Bytes()

			if !bytes.HasPrefix(raw, []byte(`{"schema_version":`)) {
				t.Fatalf("compact output does not start with structural prefix: %q", string(raw[:min(len(raw), 40)]))
			}

			// Must decode cleanly via DecodeFragment and round-trip through StructuralExport.
			key := graphfrag.ComponentKey{Purl: "pkg:generic/demo", Version: "1.0.0"}
			frag, err := graphfrag.DecodeFragment(key, raw)
			if err != nil {
				t.Fatalf("DecodeFragment: %v", err)
			}
			if _, err := graphfrag.StructuralExport(raw); err != nil {
				t.Fatalf("StructuralExport: %v", err)
			}
			if frag.GraphAlgoVersion != graphfrag.GraphAlgoVersionFor(tc.ecosystem) {
				t.Fatalf("GraphAlgoVersion = %q, want %q", frag.GraphAlgoVersion, graphfrag.GraphAlgoVersionFor(tc.ecosystem))
			}

			// Restore elided + expand edges and compare against Build(in).
			var doc graphfrag.GraphFragmentExport
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatalf("unmarshal compact doc: %v", err)
			}
			if !doc.ScanMetadata.SharedEntryCalls || !doc.ScanMetadata.ImplicitSourceFiles {
				t.Fatalf("expected elision flags set, got %+v", doc.ScanMetadata)
			}
			if doc.ScanMetadata.ToolName != "reach-miner" || doc.ScanMetadata.ToolVersion != "test" {
				t.Fatalf("tool metadata = (%q, %q), want (reach-miner, test)", doc.ScanMetadata.ToolName, doc.ScanMetadata.ToolVersion)
			}
			if len(doc.InternalEdges) != 0 {
				t.Fatalf("compact wire format should emit internal_edges_compact, got %d uncompressed edges", len(doc.InternalEdges))
			}
			doc.ExpandInternalEdges()
			doc.RestoreElided()

			want := Build(in)
			if len(doc.Functions) != len(want.Functions) {
				t.Fatalf("functions count = %d, want %d", len(doc.Functions), len(want.Functions))
			}
			if len(doc.InternalEdges) != len(want.InternalEdges) {
				t.Fatalf("internal edges count = %d, want %d", len(doc.InternalEdges), len(want.InternalEdges))
			}
			if len(doc.ExternalCalls) != len(want.ExternalCalls) {
				t.Fatalf("external calls count = %d, want %d", len(doc.ExternalCalls), len(want.ExternalCalls))
			}
			if !reflect.DeepEqual(doc.SourceLines, want.SourceLines) {
				t.Fatalf("source_lines mismatch:\n got: %#v\nwant: %#v", doc.SourceLines, want.SourceLines)
			}
		})
	}
}

func TestWriteCompact_NilGraph(t *testing.T) {
	var buf bytes.Buffer
	if err := WriteCompact(&buf, Input{Ecosystem: EcosystemNode, RootModule: "empty"}); err != nil {
		t.Fatalf("WriteCompact(nil graph): %v", err)
	}
	if !bytes.HasPrefix(buf.Bytes(), []byte(`{"schema_version":`)) {
		t.Fatalf("unexpected prefix: %q", buf.String())
	}
	var doc graphfrag.GraphFragmentExport
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.ScanMetadata.Ecosystem != EcosystemNode || doc.ScanMetadata.RootModule != "empty" {
		t.Fatalf("unexpected metadata: %+v", doc.ScanMetadata)
	}
}

func TestAppendCompactFragmentEdgeMatchesMarshalJSON(t *testing.T) {
	cases := []graphfrag.GraphFragmentCompactEdge{
		{Caller: 1, Callee: 2, Line: 10},
		{Caller: 1, Callee: 2, Line: 10, Resolution: 1, MethodName: 2, Arity: 1, EndLine: 12},
		{
			Caller: 0, Callee: 3, Line: 42, Resolution: 1, DeclaredType: 2, MethodName: 3,
			Arity: 2, ReceiverVar: 4, AssignedVar: 5, ChainID: 6, StartCol: 7, EndCol: 20,
			ResolvedReceiverType: 8, EndLine: 44,
			EntryCall: &graphfrag.GraphFragmentCallSite{
				Line:       42,
				Parameters: []graphfrag.GraphFragmentParameter{{ParameterIndex: 0}},
			},
		},
	}
	for i, edge := range cases {
		want, err := json.Marshal(edge)
		if err != nil {
			t.Fatalf("case %d marshal: %v", i, err)
		}
		var entryCall []byte
		if edge.EntryCall != nil {
			if entryCall, err = json.Marshal(edge.EntryCall); err != nil {
				t.Fatalf("case %d marshal entry call: %v", i, err)
			}
		}
		got := appendCompactFragmentEdge(nil, edge, entryCall)
		if !bytes.Equal(got, want) {
			t.Fatalf("case %d:\n got: %s\nwant: %s", i, got, want)
		}
	}
}

func TestDetectRootModule(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module \"gopkg.in/yaml.v3\" // comment\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectRootModule(dir, EcosystemGo); got != "gopkg.in/yaml.v3" {
		t.Fatalf("go root module = %q, want gopkg.in/yaml.v3", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"@scope/pkg"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectRootModule(dir, EcosystemNode); got != "@scope/pkg" {
		t.Fatalf("node root module = %q, want @scope/pkg", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "Cargo.toml"), []byte("[package]\nname = \"aes-gcm\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectRootModule(dir, EcosystemRust); got != "aes_gcm" {
		t.Fatalf("rust root module = %q, want aes_gcm", got)
	}
	if err := os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(`<project><parent><groupId>org.example</groupId></parent><artifactId>demo</artifactId></project>`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := DetectRootModule(dir, EcosystemJava); got != "org.example:demo" {
		t.Fatalf("java root module = %q, want org.example:demo", got)
	}
	if got := DetectRootModule(dir, EcosystemPython); got != "" {
		t.Fatalf("python root module = %q, want empty", got)
	}
}

func TestWriteCompactWithExtras(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "index.js"), []byte("function a() { return 1; }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	builder := callgraph.NewBuilderForEcosystem(EcosystemNode, callgraph.NewParserForEcosystem(EcosystemNode))
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "demo"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	err = WriteCompactWithExtras(&buf, Input{
		Graph:       graph,
		Ecosystem:   EcosystemNode,
		RootModule:  "demo",
		ProjectRoot: dir,
	}, func(fnIdx map[string]int, meta *graphfrag.GraphFragmentScanMetadata, writeField func(string, any) error) error {
		if len(fnIdx) == 0 {
			t.Fatal("expected non-empty functionIndex in extras callback")
		}
		meta.RulesVersion = "v1.2.3"
		meta.CryptoOps = 1
		return writeField("crypto_annotations", []graphfrag.GraphFragmentCryptoOp{{RuleID: "crypto.node.sha256"}})
	})
	if err != nil {
		t.Fatalf("WriteCompactWithExtras: %v", err)
	}
	var doc graphfrag.GraphFragmentExport
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}
	if doc.ScanMetadata.RulesVersion != "v1.2.3" || doc.ScanMetadata.CryptoOps != 1 {
		t.Fatalf("unexpected metadata: %+v", doc.ScanMetadata)
	}
	if len(doc.CryptoAnnotations) != 1 || doc.CryptoAnnotations[0].RuleID != "crypto.node.sha256" {
		t.Fatalf("unexpected crypto_annotations: %+v", doc.CryptoAnnotations)
	}
}
