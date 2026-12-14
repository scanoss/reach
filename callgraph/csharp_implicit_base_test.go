// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"
	"testing"
)

// A constructor without an initializer runs its base class's parameterless
// constructor, here declared in an enclosing namespace, as JsonTextReader runs
// JsonReader's.
func TestCSharpImplicitBaseConstructor(t *testing.T) {
	graph := buildCSharpGraph(t, map[string]string{
		"reader.cs": "namespace Acme;\npublic abstract class Reader { protected Reader() { } }\n",
		"text.cs": "using System.IO;\nnamespace Acme.Text;\n" +
			"class TextReader : Reader, System.IDisposable {\n" +
			"    public TextReader(string s) { }\n" +
			"    public TextReader() : this(\"\") { }\n" +
			"    public void Dispose() { }\n}\n",
	})
	call := graph.Functions["Acme.Text.(TextReader).<init>#1"].Calls
	if got := strings.Join(callsOf(t, graph, "Acme.Text.(TextReader).<init>#1"), ","); got != "Acme.(Reader).<init>#0" {
		t.Fatalf("calls = %q, want the base's parameterless constructor", got)
	}
	if call[0].Line != 4 || call[0].StartCol != 12 || call[0].EndCol != 22 {
		t.Errorf("site = %d:%d-%d, want the constructor's name at 4:12-22", call[0].Line, call[0].StartCol, call[0].EndCol)
	}
	// `: this(..)` delegates: the chained constructor makes the base call.
	if hasCall(t, graph, "Acme.Text.(TextReader).<init>#0", "Acme.(Reader).<init>#0") {
		t.Error("a constructor chaining to this(..) also called the base")
	}
}

// No edge is made where the base, its constructor or the constructor's
// chaining is not proven by the graph or the declaration.
func TestCSharpImplicitBaseConstructorRequiresProof(t *testing.T) {
	const declared = "class Base { public Base() { } }\n"
	for _, tc := range []struct{ name, source, ctor string }{
		{"base outside the graph", "class C : System.Exception { public C() { } }\n", "<init>#0"},
		{"interface", "interface IBase { }\nclass C : IBase { public C() { } }\n", "<init>#0"},
		{"no declared constructor", "class Base { }\nclass C : Base { public C() { } }\n", "<init>#0"},
		{"field initializer constructor", "class Base { object o = Make(); static object Make() => null; }\nclass C : Base { public C() { } }\n", "<init>#0"},
		{"explicit base with arguments", "class Base { public Base(int n) { } }\nclass C : Base { public C() : base(1) { } }\n", "<init>#0"},
		{"explicit base", declared + "class C : Base { public C(int n) : base() { } }\n", "<init>#1"},
		{"static constructor", declared + "class C : Base { static C() { } }\n", "<init>#0"},
		{"struct", declared + "struct C : Base { public C(int n) { } }\n", "<init>#1"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			graph := buildCSharpGraph(t, map[string]string{"c.cs": "namespace Acme;\n" + tc.source})
			if got := callsOf(t, graph, "Acme.(C)."+tc.ctor); len(got) != 0 {
				t.Errorf("calls = %q, want none", got)
			}
		})
	}
}

// Two candidates declaring the base settle nothing, so no edge is guessed.
func TestCSharpImplicitBaseConstructorAmbiguousBase(t *testing.T) {
	graph := buildCSharpGraph(t, map[string]string{
		"one.cs": "namespace Acme;\nclass Base { public Base() { } }\n",
		"two.cs": "namespace Other;\nclass Base { public Base() { } }\n",
		"c.cs":   "using Other;\nnamespace Acme.App;\nclass C : Base { public C() { } }\n",
	})
	if got := callsOf(t, graph, "Acme.App.(C).<init>#0"); len(got) != 0 {
		t.Errorf("calls = %q, want none", got)
	}
}
