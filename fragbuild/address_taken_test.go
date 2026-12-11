// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/callgraph"
	gf "github.com/scanoss/reach/graphfrag"
)

// A C application that reaches a library function only through a table of
// pointers has an external call to it in its fragment: from the file's
// <varinit:main>, keyed as a call of the name, marked address_taken. A call
// of a library function stays a call, with no kind. Both survive a stored
// fragment's decoding.
func TestAddressTakenExternalCallInTheFragment(t *testing.T) {
	dir := t.TempDir()
	src := `#include "lz4.h"

typedef int (*decoder_fn)(const char *, char *, int, int);
static decoder_fn table[] = { LZ4_decompress_safe };

int main(int argc, char **argv)
{
    char out[64];
    LZ4_compressBound(argc);
    return table[0](argv[1], out, argc, 64);
}
`
	if err := os.WriteFile(filepath.Join(dir, "main.c"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	graph, err := callgraph.NewBuilderForEcosystem(EcosystemC, callgraph.NewParserForEcosystem(EcosystemC)).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "myapp"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	doc := Build(Input{Graph: graph, Ecosystem: EcosystemC, RootModule: "myapp", ProjectRoot: dir})
	if doc.SchemaVersion != gf.SchemaVersion {
		t.Fatalf("schema_version = %q, want %q", doc.SchemaVersion, gf.SchemaVersion)
	}
	data, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	frag, err := gf.DecodeFragment(gf.ComponentKey{Purl: "pkg:github/me/myapp"}, data)
	if err != nil {
		t.Fatal(err)
	}
	// main reads the table, so it references the function the table holds
	// too (graph-algo-c-6), at the place it reads the table.
	want := map[[2]string]gf.ExternalCall{
		{"myapp.LZ4_decompress_safe", "myapp/main.c.<varinit:main>"}: {Caller: "myapp/main.c.<varinit:main>", Raw: "LZ4_decompress_safe", CallSite: 4, StartCol: 31, EndCol: 50, Kind: callgraph.AddressTakenKind, Resolution: gf.ResolutionExact},
		{"myapp.LZ4_decompress_safe", "myapp.main"}:                  {Caller: "myapp.main", Raw: "LZ4_decompress_safe", CallSite: 10, StartCol: 12, EndCol: 17, Kind: callgraph.AddressTakenKind, Resolution: gf.ResolutionExact},
		{"myapp.LZ4_compressBound", "myapp.main"}:                    {Caller: "myapp.main", Raw: "LZ4_compressBound", CallSite: 9, Resolution: gf.ResolutionExact},
	}
	seen := map[[2]string]bool{}
	for _, call := range frag.ExternalCalls {
		key := [2]string{call.TargetSignature, call.Caller}
		w, ok := want[key]
		if !ok {
			continue
		}
		seen[key] = true
		if call.Caller != w.Caller || call.Raw != w.Raw || call.CallSite != w.CallSite || call.Kind != w.Kind || call.Resolution != w.Resolution {
			t.Errorf("external call to %s = caller %q raw %q line %d kind %q resolution %q, want caller %q raw %q line %d kind %q resolution %q",
				call.TargetSignature, call.Caller, call.Raw, call.CallSite, call.Kind, call.Resolution, w.Caller, w.Raw, w.CallSite, w.Kind, w.Resolution)
		}
		if w.StartCol > 0 && (call.StartCol != w.StartCol || call.EndCol != w.EndCol) {
			t.Errorf("external call to %s spans %d-%d, want %d-%d", call.TargetSignature, call.StartCol, call.EndCol, w.StartCol, w.EndCol)
		}
	}
	for target := range want {
		if !seen[target] {
			t.Errorf("no external call to %s from %s; external calls %+v", target[0], target[1], frag.ExternalCalls)
		}
	}
	live, ok := gf.LiveFunctions(&frag)
	if ok && !live["myapp/main.c.<varinit:main>"] {
		t.Errorf("<varinit:main> is not live, so the table's edge reaches nothing")
	}
}
