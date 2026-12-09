// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"reflect"
	"testing"
)

func TestCPPLinkName(t *testing.T) {
	for in, want := range map[string]string{
		"zz::Codec::decode":                 "zz::Codec::decode",
		"::zz::parse":                       "zz::parse",
		"std::unique_ptr<zz::Stream>::read": "zz::Stream::read",
		"std::shared_ptr<zz::Stream>::read": "zz::Stream::read",
		"std::unique_ptr<zz::A, Del>::run":  "zz::A::run",
		"zz::Vec<std::map<int, int>>::push": "zz::Vec::push",
		"zz::Codec::operator<<":             "zz::Codec::operator<<",
		"operator<":                         "operator<",
		"parse":                             "parse",
	} {
		if got := cppLinkName(in); got != want {
			t.Errorf("cppLinkName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCPPUsings(t *testing.T) {
	got := cppUsings(map[string][]GraphFragmentImport{"a.cpp": {
		{Text: `#include "zz/codec.h"`},
		{Text: "using zz::parse;"},
		{Text: "using namespace ::zz::detail;"},
		{Text: "using Alias = zz::Codec;"},
		{Text: "using namespace std;"},
	}})
	want := map[string][]string{"a.cpp": {"zz::parse", "zz::detail::", "std::"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("cppUsings = %v, want %v", got, want)
	}
}
