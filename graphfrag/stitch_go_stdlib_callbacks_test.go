// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"fmt"
	"testing"
)

func TestGoStdlibPackage(t *testing.T) {
	for key, want := range map[string]string{
		"io.Copy":                          "io",
		"encoding/json.Unmarshal":          "encoding/json",
		"encoding/json.(*Decoder).Decode":  "encoding/json",
		"net/http.ListenAndServe":          "net/http",
		"github.com/pires/go-proxyproto.X": "",
		"example.com/lib.(*Conn).Read":     "",
		"Copy":                             "",
	} {
		if got := goStdlibPackage(key); got != want {
			t.Errorf("goStdlibPackage(%q) = %q, want %q", key, got, want)
		}
	}
}

func TestGoParamCountMatches(t *testing.T) {
	cases := []struct {
		fn     *Function
		params int
		want   bool
	}{
		{&Function{ParameterTypes: []string{"[]byte"}}, 1, true},
		{&Function{ParameterTypes: []string{"[]byte"}}, 0, false},
		{&Function{CanonicalSignature: "example.com/lib.*Key.MarshalJSON(): ([]byte, error)"}, 0, true},
		{&Function{CanonicalSignature: "example.com/lib.T.Less(func(int, int) bool): bool"}, 1, true},
		{&Function{CanonicalSignature: "example.com/lib.T.Less(func(int, int) bool): bool"}, 2, false},
		{&Function{}, 2, true}, // nothing to check: a candidate
		{nil, 1, true},
	}
	for _, c := range cases {
		if got := goParamCountMatches(c.fn, c.params); got != c.want {
			t.Errorf("goParamCountMatches(%+v, %d) = %v, want %v", c.fn, c.params, got, c.want)
		}
	}
}

func TestFlipGoReceiverPointer(t *testing.T) {
	for key, want := range map[string]string{
		"example.com/lib.(Point).M":  "example.com/lib.(*Point).M",
		"example.com/lib.(*Point).M": "example.com/lib.(Point).M",
		"example.com/lib.F":          "",
	} {
		got, ok := flipGoReceiverPointer(key)
		if (want == "") == ok || got != want {
			t.Errorf("flipGoReceiverPointer(%q) = %q, %v; want %q", key, got, ok, want)
		}
	}
}

func TestGoStdlibCallbacksForKeysByFunction(t *testing.T) {
	for key, want := range map[string]bool{
		"io.Copy":                                    true,
		"fmt.Sprintf":                                true,
		"encoding/binary.Read":                       true,
		"encoding/binary.Write":                      true,
		"encoding/binary.(ByteOrder).PutUint16":      false,
		"encoding/binary.Uvarint":                    false,
		"encoding/base64.(*Encoding).EncodeToString": false,
		"encoding/base64.NewEncoder":                 true,
		"encoding/hex.EncodeToString":                false,
		"encoding/pem.Decode":                        false,
		"encoding/pem.Encode":                        true,
		"errors.New":                                 false,
		"errors.Is":                                  true,
		"sort.Strings":                               false,
		"sort.Sort":                                  true,
		"strings.ToUpper":                            false,
	} {
		if got := len(goStdlibCallbacksFor(key)) > 0; got != want {
			t.Errorf("goStdlibCallbacksFor(%q) calls back = %v, want %v", key, got, want)
		}
	}
}

// A Go closure with thousands of stdlib callback call sites and hundreds of
// String()/Read() methods must stitch through synthetic hubs in linear space
// rather than quadratic O(calls * methods), while still marking callback-only
// crypto operations unknown (unresolved_dispatch), recording candidate
// components on suppressed edges, and preserving Go package init semantics.
func TestGoStdlibCallbackHubScaleAndSemantics(t *testing.T) {
	root := ComponentKey{Purl: "pkg:golang/example.com/app", Version: "v1.0.0"}
	dep := ComponentKey{Purl: "pkg:golang/example.com/dep", Version: "v1.0.0"}
	deps := DependencyGraph{
		root: {dep},
	}

	rootFrag := Fragment{
		Component:        root,
		GraphAlgoVersion: GraphAlgoVersionGo,
	}
	const numCallers = 500
	for i := 0; i < numCallers; i++ {
		caller := fmt.Sprintf("example.com/app.caller%d", i)
		rootFrag.Functions = append(rootFrag.Functions, Function{Signature: caller})
		rootFrag.ExternalCalls = append(rootFrag.ExternalCalls,
			ExternalCall{Caller: caller, TargetSignature: "fmt.Sprintf", Resolution: ResolutionExact},
			ExternalCall{Caller: caller, TargetSignature: "io.Copy", Resolution: ResolutionExact},
		)
	}
	// Same-package callback method in root: init in root's own package must NOT
	// be entered from itself via the hub.
	rootFrag.Functions = append(rootFrag.Functions,
		Function{Signature: "example.com/app.(*localType).String", ParameterTypes: []string{}},
		Function{Signature: "example.com/app.<init:a#1>"},
	)

	depFrag := Fragment{
		Component:        dep,
		GraphAlgoVersion: GraphAlgoVersionGo,
	}
	const numMethods = 400
	for i := 0; i < numMethods; i++ {
		sig := fmt.Sprintf("example.com/dep.(*T%d).String", i)
		depFrag.Functions = append(depFrag.Functions, Function{Signature: sig, ParameterTypes: []string{}})
	}
	cryptoTarget := "example.com/dep.(*T0).String"
	depFrag.Functions = append(depFrag.Functions, Function{Signature: "example.com/dep.<init:d#1>"})
	depFrag.CryptoOperations = []CryptoOperation{
		{Function: cryptoTarget, FindingID: "f-cb", RuleID: "test.rule"},
		{Function: "example.com/dep.<init:d#1>", FindingID: "f-init", RuleID: "test.rule"},
	}

	fragments := map[ComponentKey]Fragment{
		root: rootFrag,
		dep:  depFrag,
	}
	res, err := StitchWithOptions(root, deps, fragments, StitchOptions{
		EntryRootedOnly:   true,
		GoPackageInit:     true,
		EnteredComponents: true,
	})
	if err != nil {
		t.Fatalf("StitchWithOptions: %v", err)
	}
	if !res.Entered(dep) {
		t.Fatalf("expected dep to be entered via stdlib callback hub")
	}
	if !res.unresolvedDispatchOps[graphNode{Component: dep, Function: cryptoTarget}] {
		t.Errorf("expected callback target %s to be marked unresolved_dispatch", cryptoTarget)
	}
	if !res.unresolvedDispatchOps[graphNode{Component: dep, Function: "example.com/dep.<init:d#1>"}] {
		t.Errorf("expected dep package init to be marked unresolved_dispatch when entered via hub")
	}
	if len(res.Suppressed) == 0 {
		t.Fatalf("expected suppressed edges to be recorded for unresolved stdlib callback calls")
	}
	foundDepCandidate := false
	for _, se := range res.Suppressed {
		for _, c := range se.Candidates {
			if c == dep {
				foundDepCandidate = true
				break
			}
		}
	}
	if !foundDepCandidate {
		t.Errorf("suppressed stdlib callback edge lost dep in CandidateComponents")
	}
}
