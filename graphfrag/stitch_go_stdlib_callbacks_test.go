// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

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
