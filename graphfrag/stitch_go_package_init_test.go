// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

func TestGoSignaturePackage(t *testing.T) {
	for sig, want := range map[string]string{
		"cosmossdk.io/math.FormatDec":        "cosmossdk.io/math",
		"cosmossdk.io/math.(LegacyDec).Quo":  "cosmossdk.io/math",
		"example.com/lib.(*checker).commit":  "example.com/lib",
		"cosmossdk.io/math.<init:dec#2>":     "cosmossdk.io/math",
		"cosmossdk.io/math.<varinit:dec>":    "cosmossdk.io/math",
		"gopkg.in/yaml.v3.Unmarshal":         "gopkg.in/yaml.v3",
		"gopkg.in/yaml.v3.(*Decoder).Decode": "gopkg.in/yaml.v3",
		"main.main":                          "main",
	} {
		if got := goSignaturePackage(sig); got != want {
			t.Errorf("goSignaturePackage(%q) = %q, want %q", sig, got, want)
		}
	}
	if pkg, ok := goInitializerPackage("gopkg.in/yaml.v3.<init:yaml#1>"); !ok || pkg != "gopkg.in/yaml.v3" {
		t.Errorf("goInitializerPackage = %q, %v", pkg, ok)
	}
	if _, ok := goInitializerPackage("example.com/lib.(*T).init"); ok {
		t.Error("a method named init is no package initializer")
	}
}
