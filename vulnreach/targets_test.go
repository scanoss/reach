// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"testing"

	"github.com/scanoss/reach/vulnreach/affected"
)

func cardWith(advisory string, targets ...Target) *Card {
	return &Card{RuleID: RuleIDPrefix + advisory, Advisory: advisory, PURL: "pkg:pypi/pyyaml", Targets: targets}
}

func TestAnnotateExactAndLenient(t *testing.T) {
	lib := ComponentKey{Purl: "pkg:pypi/pyyaml", Version: "5.3.1"}
	frag := Fragment{Component: lib, Functions: []Function{
		{Signature: "yaml.load", FilePath: "yaml/__init__.py", StartLine: 10},
		{Signature: "yaml.constructor.(FullConstructor).make_python_instance#2", FilePath: "yaml/constructor.py", StartLine: 40, EndLine: 60},
		{Signature: "yaml.dump", FilePath: "yaml/__init__.py", StartLine: 90},
		{Signature: "yaml.(Dumper).emit#1"},
		{Signature: "yaml.(Dumper).emit#2"},
	}}
	card := cardWith("GHSA-1",
		Target{Function: "yaml.constructor.(FullConstructor).make_python_instance#2", Role: RoleRootCause}, // exact
		Target{Function: "yaml.(load)#2", Role: RoleTrigger},                                               // graph has no arity or parentheses: lenient
		Target{Function: "yaml.(Dumper).emit#9", Role: RoleTrigger},                                        // two overloads: both, lenient
		Target{Function: "yaml.gone#1", Role: RoleTrigger},                                                 // not in the graph
	)
	got := Annotate(frag, []*Card{card})

	byFunction := map[string]ResolvedTarget{}
	for _, r := range got.Resolved {
		byFunction[r.Function] = r
	}
	if len(got.Resolved) != 4 {
		t.Fatalf("resolved = %+v", got.Resolved)
	}
	if r := byFunction["yaml.constructor.(FullConstructor).make_python_instance#2"]; r.Lenient || r.Target.Role != RoleRootCause {
		t.Errorf("exact = %+v", r)
	}
	for _, key := range []string{"yaml.load", "yaml.(Dumper).emit#1", "yaml.(Dumper).emit#2"} {
		if r, ok := byFunction[key]; !ok || !r.Lenient {
			t.Errorf("%s = %+v, want a lenient match", key, r)
		}
	}
	if len(got.Unresolved) != 1 || got.Unresolved[0].Target.Function != "yaml.gone#1" || got.Unresolved[0].Card != card {
		t.Errorf("unresolved = %+v", got.Unresolved)
	}

	// The annotations are on the copy, positioned on the function, with ids
	// that differ per function even when no position is recorded.
	if len(frag.CryptoOperations) != 0 {
		t.Error("Annotate changed the fragment it was given")
	}
	ops := got.Fragment.CryptoOperations
	if len(ops) != 4 {
		t.Fatalf("operations = %+v", ops)
	}
	ids := map[string]bool{}
	served := map[string]bool{}
	for _, op := range ops {
		if op.FindingID == "" || ids[op.FindingID] {
			t.Errorf("annotation id %q is empty or repeated", op.FindingID)
		}
		ids[op.FindingID] = true
		s := ServedFindingID(got.Fragment.Module, lib.Version, op)
		if s == "" || served[s] {
			t.Errorf("served id %q is empty or repeated for %+v", s, op)
		}
		served[s] = true
		if op.Symbol != op.Function {
			t.Errorf("symbol %q != function %q", op.Symbol, op.Function)
		}
	}
	if op := ops[1]; op.Function != "yaml.load" || op.FilePath != "yaml/__init__.py" || op.StartLine != 10 {
		t.Errorf("load annotation = %+v", op)
	}
	if got.Fragment.Module != "pyyaml" {
		t.Errorf("module = %q", got.Fragment.Module)
	}
}

func TestAnnotateTwoCardsOneFunction(t *testing.T) {
	frag := Fragment{Component: ComponentKey{Purl: "pkg:pypi/pyyaml", Version: "5.3.1"}, Functions: []Function{{Signature: "yaml.load"}}}
	a := cardWith("GHSA-1", Target{Function: "yaml.load", Role: RoleTrigger})
	b := cardWith("GHSA-2", Target{Function: "yaml.load", Role: RoleRootCause})
	got := Annotate(frag, []*Card{a, b})
	if len(got.Resolved) != 2 || got.Resolved[0].FindingID == got.Resolved[1].FindingID {
		t.Fatalf("resolved = %+v", got.Resolved)
	}
	if s0, s1 := ServedFindingID(got.Fragment.Module, "5.3.1", got.Fragment.CryptoOperations[0]), ServedFindingID(got.Fragment.Module, "5.3.1", got.Fragment.CryptoOperations[1]); s0 == s1 {
		t.Errorf("served ids collide: %s", s0)
	}
}

func TestCardsAffecting(t *testing.T) {
	mk := func(adv string, a affected.Affected) *Card { return &Card{Advisory: adv, Affected: a} }
	rng := affected.Range{Type: affected.TypeEcosystem, Events: []affected.Event{{Introduced: "0"}, {Fixed: "5.4"}}}
	git := affected.Range{Type: affected.TypeGit, Events: []affected.Event{{Introduced: "0"}}}
	in, unknown, out := CardsAffecting([]*Card{
		mk("old", affected.Affected{Ranges: []affected.Range{rng}}),
		mk("fixed", affected.Affected{Ranges: []affected.Range{{Type: affected.TypeEcosystem, Events: []affected.Event{{Introduced: "0"}, {Fixed: "5.0"}}}}}),
		mk("git", affected.Affected{Ranges: []affected.Range{git}}),
	}, affected.PyPI, "5.3.1")
	if len(in) != 1 || in[0].Advisory != "old" || len(unknown) != 1 || unknown[0].Advisory != "git" || len(out) != 1 || out[0].Advisory != "fixed" {
		t.Errorf("in=%v unknown=%v out=%v", in, unknown, out)
	}
}

func TestCanonicalName(t *testing.T) {
	for in, want := range map[string]string{
		"yaml.(load)#2":                "yaml.load",
		"a.b.(C).m#0":                  "a.b.C.m",
		"a.b.C.m":                      "a.b.C.m",
		"org.example.(Codec).decode#1": "org.example.Codec.decode",
		" jwt.algorithms.(RSA).sign ":  "jwt.algorithms.RSA.sign",
	} {
		if got := canonicalName(in); got != want {
			t.Errorf("canonicalName(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestResolveNormalizedIsNotLenient(t *testing.T) {
	idx := newFunctionIndex(Fragment{Functions: []Function{
		{Signature: "gopkg.in/yaml.v3.(*parser).peek"},
		{Signature: "gopkg.in/yaml.v3.(*Decoder).Decode"},
		{Signature: "a.(T).run#1"},
	}})
	for _, tc := range []struct {
		key     string
		want    string
		lenient bool
	}{
		{"gopkg.in/yaml.v3.parser.peek", "gopkg.in/yaml.v3.(*parser).peek", false},
		{"gopkg.in/yaml.v3.Decoder.Decode", "gopkg.in/yaml.v3.(*Decoder).Decode", false},
		{"a.T.run#1", "a.(T).run#1", false},
		{"a.T.run#2", "a.(T).run#1", true}, // another arity may be another overload
		{"a.T.run", "a.(T).run#1", true},
	} {
		keys, lenient := idx.resolve(tc.key)
		if len(keys) != 1 || keys[0] != tc.want || lenient != tc.lenient {
			t.Errorf("resolve(%q) = %v lenient=%v, want %s lenient=%v", tc.key, keys, lenient, tc.want, tc.lenient)
		}
	}
}

// A target naming a method a class inherits resolves to the method of the
// nearest base that defines it (requests' Session.rebuild_proxies is
// SessionRedirectMixin's), as an exact match. An unresolved base, recorded
// with its candidates joined by "|", resolves leniently; a cycle ends.
func TestAnnotateInheritedMethod(t *testing.T) {
	lib := ComponentKey{Purl: "pkg:pypi/requests", Version: "2.30.0"}
	frag := Fragment{
		Component: lib,
		Functions: []Function{
			{Signature: "requests.sessions.(SessionRedirectMixin).rebuild_proxies"},
			{Signature: "requests.sessions.(Base).send"},
			{Signature: "requests.sessions.(Session).send"},
			{Signature: "requests.adapters.(HTTPAdapter).close"},
		},
		Supertypes: map[string][]string{
			"requests.sessions.SessionRedirectMixin": {},
			"requests.sessions.Session":              {"requests.sessions.SessionRedirectMixin", "requests.sessions.Base"},
			"requests.sessions.Child":                {"requests.sessions.Session"},
			"requests.sessions.Guess":                {"requests.adapters.HTTPAdapter|other.HTTPAdapter"},
			"requests.sessions.Loop":                 {"requests.sessions.Loop2"},
			"requests.sessions.Loop2":                {"requests.sessions.Loop"},
		},
	}
	card := cardWith("GHSA-j8r2-6x86-q33q",
		Target{Function: "requests.sessions.Session.rebuild_proxies", Role: RoleRootCause},
		Target{Function: "requests.sessions.(Child).rebuild_proxies", Role: RoleTrigger},
		Target{Function: "requests.sessions.Session.send", Role: RoleTrigger},
		Target{Function: "requests.sessions.Guess.close", Role: RoleTrigger},
		Target{Function: "requests.sessions.Session.gone", Role: RoleTrigger},
		Target{Function: "requests.sessions.Loop.spin", Role: RoleTrigger},
	)
	got := Annotate(frag, []*Card{card})
	resolved := map[string]ResolvedTarget{}
	for _, r := range got.Resolved {
		resolved[r.Target.Function] = r
	}
	for target, want := range map[string]struct {
		function string
		lenient  bool
	}{
		"requests.sessions.Session.rebuild_proxies": {"requests.sessions.(SessionRedirectMixin).rebuild_proxies", false},
		"requests.sessions.(Child).rebuild_proxies": {"requests.sessions.(SessionRedirectMixin).rebuild_proxies", false},
		"requests.sessions.Session.send":            {"requests.sessions.(Session).send", false},
		"requests.sessions.Guess.close":             {"requests.adapters.(HTTPAdapter).close", true},
	} {
		r, ok := resolved[target]
		if !ok || r.Function != want.function || r.Lenient != want.lenient {
			t.Errorf("%s resolved to %+v, want %s (lenient %v)", target, r, want.function, want.lenient)
		}
	}
	if len(got.Resolved) != 4 || len(got.Unresolved) != 2 {
		t.Errorf("resolved %d, unresolved %+v", len(got.Resolved), got.Unresolved)
	}
}
