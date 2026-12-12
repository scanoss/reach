// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"testing"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

// The end-to-end tests load real card files, build small applications and
// libraries as graph fragments, and read the verdicts Analyze serves.

func loadCards(t *testing.T, dir string) *CardSet {
	t.Helper()
	set, err := LoadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(set.Invalid) != 0 {
		t.Fatalf("invalid cards: %v", set.Invalid)
	}
	return set
}

// PyYAML < 5.4: the pyyaml advisory over four applications, one per
// verdict the Loader condition produces.
func TestEndToEndPyYAML(t *testing.T) {
	cards := loadCards(t, "testdata/e2e/cards/python")
	run := func(calls ...appCall) AdvisoryVerdict {
		in := yamlInput(cards.Cards, calls...)
		in.Cards = cards
		return only(t, mustAnalyze(t, in))
	}
	load := func(args ...gf.Parameter) appCall { return loadCall(args...) }

	t.Run("reachable: unsafe Loader by keyword", func(t *testing.T) {
		v := run(load(opaque(0, "stream"), keyword(1, "Loader", "yaml.UnsafeLoader")))
		if v.Verdict != Reachable || v.ConditionsOutcome != Met {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("reachable: unsafe Loader by position", func(t *testing.T) {
		if v := run(load(opaque(0, "stream"), pos(1, "yaml.Loader"))); v.Verdict != Reachable {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("reachable: Loader left to the default", func(t *testing.T) {
		if v := run(load(opaque(0, "stream"))); v.Verdict != Reachable {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("reachable: full_load", func(t *testing.T) {
		v := run(appCall{caller: "app.main.run", target: fnFullLoad, line: 8, args: []gf.Parameter{opaque(0, "stream")}})
		if v.Verdict != Reachable || v.Conditions[0].Outcome != Met {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("conditional: Loader chosen at run time", func(t *testing.T) {
		v := run(load(opaque(0, "stream"), opaque(1, "loader_cls")))
		if v.Verdict != Conditional || v.ConditionsOutcome != Undetermined {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("conditional: SafeLoader, conditions not met", func(t *testing.T) {
		v := run(load(opaque(0, "stream"), keyword(1, "Loader", "yaml.SafeLoader")))
		if v.Verdict != Conditional || v.Reason != ReasonConditionsNotMet || v.ConditionsOutcome != NotMet || len(v.CallChains) == 0 {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("conditional: safe_load, conditions not met", func(t *testing.T) {
		v := run(appCall{caller: "app.main.run", target: fnSafeLoad, line: 8, args: []gf.Parameter{opaque(0, "stream")}})
		if v.Verdict != Conditional || v.Reason != ReasonConditionsNotMet {
			t.Errorf("verdict = %+v", v)
		}
	})
	t.Run("unreachable: the application only dumps", func(t *testing.T) {
		v := run(dumpOnly())
		if v.Verdict != Unreachable || v.Reason != "" || len(v.CallChains) != 0 || v.Partial {
			t.Errorf("verdict = %+v", v)
		}
		for _, target := range v.Targets {
			if len(target.Resolved) != 1 || target.Lenient || target.Reachability != appreach.VerdictUnreachable {
				t.Errorf("target = %+v", target)
			}
		}
	})
}

// The generator's card keys carry arity and parentheses the graph does not:
// they resolve by name, and a name-level match can prove a chain but never
// its absence.
func TestEndToEndPyYAMLLenientCard(t *testing.T) {
	cards := loadCards(t, "testdata/cards")
	in := yamlInput(cards.Cards, dumpOnly())
	in.Cards = cards
	v := only(t, mustAnalyze(t, in))
	if v.Verdict != Unknown || v.Reason != ReasonLenientTargetResolution {
		t.Errorf("dump only: %+v", v)
	}
	in = yamlInput(cards.Cards, loadCall(opaque(0, "stream"), keyword(1, "Loader", "yaml.UnsafeLoader")))
	in.Cards = cards
	if v := only(t, mustAnalyze(t, in)); v.Verdict != Reachable {
		t.Errorf("unsafe load: %+v", v)
	}
}

const (
	webKeyPurl   = "pkg:maven/org.example/web"
	codecKeyPurl = "pkg:maven/org.example/codec"
	javaHandle   = "org.example.web.(Handler).handle#1"
	javaStatus   = "org.example.web.(Handler).status#0"
	javaDecode   = "org.example.codec.(Codec).decode#1"
)

func javaFragments(t *testing.T, codecVersion string) (map[ComponentKey]Fragment, ComponentKey, ComponentKey) {
	t.Helper()
	web := ComponentKey{Purl: webKeyPurl, Version: "1.5.0"}
	codec := ComponentKey{Purl: codecKeyPurl, Version: codecVersion}
	webFragment, err := gf.DecodeFragment(web, []byte(`{
	  "schema_version": "graph-fragment-1.25",
	  "scan_metadata": {"ecosystem": "java", "root_module": "org.example:web"},
	  "functions": [
	    {"key": "org.example.web.(Handler).handle#1", "function_name": "org.example.web.Handler.handle", "file_path": "Handler.java", "start_line": 12},
	    {"key": "org.example.web.(Handler).status#0", "function_name": "org.example.web.Handler.status", "file_path": "Handler.java", "start_line": 30}
	  ],
	  "external_calls": [{
	    "caller_key": "org.example.web.(Handler).handle#1",
	    "target_key": "org.example.codec.(Codec).decode#1",
	    "line": 14, "resolution": "exact"
	  }]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	codecFragment, err := gf.DecodeFragment(codec, []byte(`{
	  "schema_version": "graph-fragment-1.25",
	  "scan_metadata": {"ecosystem": "java", "root_module": "org.example:codec"},
	  "functions": [
	    {"key": "org.example.codec.(Codec).decode#1", "function_name": "org.example.codec.Codec.decode", "file_path": "Codec.java", "start_line": 40},
	    {"key": "org.example.codec.(Codec).encode#1", "function_name": "org.example.codec.Codec.encode", "file_path": "Codec.java", "start_line": 60}
	  ]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	return map[ComponentKey]Fragment{web: webFragment, codec: codecFragment}, web, codec
}

func javaInput(t *testing.T, codecVersion, appCalls string) (Input, *CardSet) {
	t.Helper()
	fragments, _, _ := javaFragments(t, codecVersion)
	cards := loadCards(t, "testdata/e2e/cards/java")
	return Input{
		Dependencies: []appreach.Dependency{
			{Purl: webKeyPurl, Version: "1.5.0", Direct: true, Requires: []string{codecKeyPurl}},
			{Purl: codecKeyPurl, Version: codecVersion},
		},
		Fragments: fragments,
		CallSites: appSites(appCall{caller: "com.acme.(App).main#1", target: appCalls, line: 9}),
		Cards:     cards,
	}, cards
}

// An unconditional sink two dependencies away: the application calls the web
// library, which calls the vulnerable codec it depends on.
func TestEndToEndJavaTransitive(t *testing.T) {
	in, _ := javaInput(t, "2.3.1", javaHandle)
	v := only(t, mustAnalyze(t, in))
	if v.Verdict != Reachable || v.Direct || v.Purl != codecKeyPurl || v.Version != "2.3.1" || v.Severity != "CRITICAL" {
		t.Fatalf("verdict = %+v", v)
	}
	if v.Conditions != nil || v.ConditionsOutcome != "" {
		t.Errorf("an unconditional card reports conditions: %+v", v)
	}
	if len(v.CallChains) != 1 {
		t.Fatalf("chains = %+v", v.CallChains)
	}
	var got []string
	for _, f := range v.CallChains[0].Frames {
		got = append(got, f.Component+" "+f.Function)
	}
	want := []string{
		"pkg:generic/project com.acme.(App).main#1",
		"pkg:maven/org.example/web@1.5.0 " + javaHandle,
		"pkg:maven/org.example/codec@2.3.1 " + javaDecode,
	}
	if len(got) != len(want) || got[0] != want[0] || got[1] != want[1] || got[2] != want[2] {
		t.Errorf("chain = %v, want %v", got, want)
	}

	// Through a web function that never reaches the codec the sink is not reached.
	in, _ = javaInput(t, "2.3.1", javaStatus)
	if v := only(t, mustAnalyze(t, in)); v.Verdict != Unreachable || v.Reason != "" {
		t.Errorf("status verdict = %+v", v)
	}

	// 2.4.0 is the fix: no verdict, and the advisory is listed apart.
	in, _ = javaInput(t, "2.4.0", javaHandle)
	r := mustAnalyze(t, in)
	if len(r.Verdicts) != 0 || len(r.NotAffectedVersion) != 1 || r.NotAffectedVersion[0].Version != "2.4.0" {
		t.Errorf("fixed version: %+v", r)
	}
	// 2.0 is the first affected version, 1.9 is not.
	in, _ = javaInput(t, "2.0", javaHandle)
	if v := only(t, mustAnalyze(t, in)); v.Verdict != Reachable {
		t.Errorf("2.0 verdict = %+v", v)
	}
	in, _ = javaInput(t, "1.9", javaHandle)
	if r := mustAnalyze(t, in); len(r.Verdicts) != 0 || len(r.NotAffectedVersion) != 1 {
		t.Errorf("1.9: %+v", r)
	}
}

// Both web and other depend on codec. Only web.handle calls codec.decode.
func TestEndToEndMissingGraphDiamond(t *testing.T) {
	web := ComponentKey{Purl: webKeyPurl, Version: "1.5.0"}
	other := ComponentKey{Purl: "pkg:maven/org.example/other", Version: "1"}
	for _, tc := range []struct {
		name, call    string
		missing       ComponentKey
		otherRequires []string
		want          Verdict
		reason        string
	}{
		{"complete positive", javaHandle, ComponentKey{}, []string{codecKeyPurl}, Reachable, ""},
		{"complete negative", javaStatus, ComponentKey{}, []string{codecKeyPurl}, Unreachable, ""},
		{"missing caller", javaHandle, web, []string{codecKeyPurl}, Unknown, ReasonDependencyWithoutGraph},
		{"preserve positive", javaHandle, other, []string{codecKeyPurl}, Reachable, ""},
		{"unrelated missing", javaStatus, other, nil, Unreachable, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in, _ := javaInput(t, "2.3.1", tc.call)
			in.Dependencies = append(in.Dependencies, appreach.Dependency{
				Purl: other.Purl, Version: other.Version, Direct: true, Requires: tc.otherRequires,
			})
			in.Fragments[other] = Fragment{Component: other}
			delete(in.Fragments, tc.missing)
			v := only(t, mustAnalyze(t, in))
			if v.Verdict != tc.want || v.Reason != tc.reason {
				t.Errorf("codec: got %s:%s, want %s:%s", v.Verdict, v.Reason, tc.want, tc.reason)
			}
		})
	}
}

// The codec has no graph: whatever the application calls, the verdict cannot
// be unreachable.
func TestEndToEndJavaDependencyWithoutGraph(t *testing.T) {
	in, _ := javaInput(t, "2.3.1", javaStatus)
	delete(in.Fragments, ComponentKey{Purl: codecKeyPurl, Version: "2.3.1"})
	v := only(t, mustAnalyze(t, in))
	if v.Verdict != Unknown || v.Reason != ReasonDependencyWithoutGraph {
		t.Errorf("verdict = %+v", v)
	}
}
