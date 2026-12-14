// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

func TestCSharpForwardedParams(t *testing.T) {
	graph := buildCSharpGraph(t, map[string]string{"Wrapper.cs": `
namespace Demo;
static class Wrapper {
    static int Read(string text, params object[] tail) {
        return Read<object>(text, x => x, tail);
    }
    static int Read<T>(string text, params object[] tail) {
        return Read<T>(text, x => x, tail);
    }
    static int Read<T>(string text, System.Func<T,T> configure, params object[] args) => 0;
    static int Direct(string text) => Read<object>(text, x => x);
}`})
	const prefix = "Demo.(Wrapper)."
	calls := graph.Functions[prefix+"Read#1"].Calls
	if len(calls) != 2 {
		t.Fatalf("expected both wrappers, got %v", calls)
	}
	for _, call := range calls {
		if call.Callee.String() != prefix+"Read#2" || len(call.Arguments) != 3 || call.Arguments[2] != "tail" {
			t.Errorf("forwarded target = %v, args = %v", call.Callee, call.Arguments)
		}
	}
	if !hasCall(t, graph, prefix+"Direct#1", prefix+"Read#2") {
		t.Error("lost the call omitting params")
	}
}

func TestCSharpForwardedParamsRequiresProof(t *testing.T) {
	const (
		direct = "Read<T>(text, x => x, tail)"
		full   = "static int Read<T>(string text, System.Func<T,T> configure, params object[] args) => 0;"
	)
	for _, tc := range []struct{ name, class, call, overloads string }{
		{"ordinary lower arity", "static", direct, "static int Read<T>(string s, int n) => 0;"},
		{"ordinary exact arity", "static", direct, full + " static int Read<T>(string s, System.Func<T,T> f, object[] a) => 1;"},
		{"shared key", "static", direct, full + " static int Read<T>(string s, System.Func<int,T> f, params object[] a) => 1;"},
		{"competing params", "static", direct, full + " static int Read<T>(params object[] a) => 1;"},
		{"wrong array", "static", direct, "static int Read<T>(string s, System.Func<T,T> f, params string[] a) => 0;"},
		{"wrong fixed type", "static", direct, "static int Read<T>(int s, System.Func<T,T> f, params object[] a) => 0;"},
		{"wrong type argument count", "static", direct, "static int Read<T,U>(string s, System.Func<T,T> f, params object[] a) => 0;"},
		{"other receiver", "static", "Other.Read<T>(text, x => x, tail)", full},
		{"unrelated array", "static", "Read<T>(text, x => x, other)", full},
		{"partial class", "static partial", direct, full},
		{"instance owner", "", direct, full},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := parseOneCSharp(t, "namespace Demo; "+tc.class+" class Wrapper { static int Read<T>(string text, params object[] tail) => "+tc.call+"; "+tc.overloads+" }")
			calls := csharpCallsOf(t, a, "Read")
			if len(calls) != 1 || calls[0].Callee.Name != "Read#3" {
				t.Errorf("want original arity, got %v", calls)
			}
		})
	}
}
