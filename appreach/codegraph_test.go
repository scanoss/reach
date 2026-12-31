// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package appreach

import (
	"reflect"
	"testing"
)

// A served Python graph keeps its exports, which the stitch joins a client's
// public-name call through.
func TestDecodeProducerGraphKeepsExports(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"schema_version":"graph-fragment-1.24","scan_metadata":{"ecosystem":"python","graph_algo_version":"graph-algo-py-20"},
		"functions":[{"key":"jwt.api_jwt.(PyJWT).encode"}],"exports":{"jwt.encode":"jwt.api_jwt.(PyJWT).encode"}}`)
	frag, err := DecodeProducerGraph(ComponentKey{Purl: "pkg:pypi/pyjwt", Version: "2.13.0"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"jwt.encode": "jwt.api_jwt.(PyJWT).encode"}; !reflect.DeepEqual(frag.Exports, want) {
		t.Fatalf("exports %v, want %v", frag.Exports, want)
	}
}

// A served Go graph keeps which packages each of its packages imports: the
// stitch runs only the initializers of packages the program links.
func TestDecodeProducerGraphKeepsGoImports(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"schema_version":"graph-fragment-1.41","scan_metadata":{"ecosystem":"go","graph_algo_version":"graph-algo-go-22"},
		"functions":[{"key":"example.com/m/a.F","file_path":"a/f.go"}],
		"imports":{"a/f.go":[{"line":3,"module":"example.com/m/b","alias":"bb"}]}}`)
	frag, err := DecodeProducerGraph(ComponentKey{Purl: "pkg:golang/example.com/m", Version: "v1.0.0"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string][]string{"example.com/m/a": {"example.com/m/b"}}; !reflect.DeepEqual(frag.GoImports, want) {
		t.Fatalf("go imports %v, want %v", frag.GoImports, want)
	}
}

// A served Go graph keeps the conditions its producer recorded: without them
// the decoder would serve every call as unconditional.
func TestDecodeProducerGraphKeepsGoGuards(t *testing.T) {
	t.Parallel()
	raw := []byte(`{"schema_version":"graph-fragment-1.43","scan_metadata":{"ecosystem":"go","graph_algo_version":"graph-algo-go-24","go_guards":true},
		"functions":[{"key":"example.com/m.F","file_path":"f.go"}],
		"go_guards":[{"function":0,"guards":[{"kind":"if","expression":"c.TLS","line":4,"start_line":4,"start_col":11,"end_line":6,"end_col":3}]}]}`)
	frag, err := DecodeProducerGraph(ComponentKey{Purl: "pkg:golang/example.com/m", Version: "v1.0.0"}, raw)
	if err != nil {
		t.Fatal(err)
	}
	if got := frag.GoGuards["example.com/m.F"]; len(got) != 1 || got[0].Expression != "c.TLS" {
		t.Fatalf("go guards %+v, want the recorded condition", frag.GoGuards)
	}
}
