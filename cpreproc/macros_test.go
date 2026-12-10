// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cpreproc

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFunctionMacros(t *testing.T) {
	got := FunctionMacros(`#define DEC(a,b) LZ4_decompress_safe(a, b, 1, 4)
#define LIMIT 16
#  define WRAP(fn, x) do { if (check(x)) fn(x); /* log(x) */ } \
	while (sizeof(x) && finish(x))
#define SELF(x) SELF(x)
#define api_function isvcd_api_function /* the SVC decoder */
#define INLINE inline
#define SELF_ALIAS SELF_ALIAS
#define WIDE unsigned int
int not_a_macro(int a);
`)
	want := map[string][]string{
		"DEC":          {"LZ4_decompress_safe"},
		"WRAP":         {"check", "finish"},
		"SELF":         nil,
		"api_function": {"isvcd_api_function"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("FunctionMacros = %#v, want %#v", got, want)
	}
}

func TestFunctionMacrosInDir(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"include/dec.h": "#define DEC(a) inflate_a(a)\n",
		"src/dec.c":     "#define DEC(a) inflate_b(a)\n",
		"README.md":     "#define DOC(a) nothing(a)\n",
	}
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := FunctionMacrosInDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || len(got["DEC"]) != 2 {
		t.Fatalf("FunctionMacrosInDir = %#v, want DEC calling inflate_a and inflate_b", got)
	}
}
