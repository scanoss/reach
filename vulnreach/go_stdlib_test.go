// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"testing"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The Go standard library is pkg:golang/stdlib, pinned by the go directive.
// No go.mod requires it, so the closure's edges never name it; every Go
// module calls into it all the same.
var (
	stdlibKey = ComponentKey{Purl: "pkg:golang/stdlib", Version: "1.25.0"}
	mailerKey = ComponentKey{Purl: "pkg:golang/example.com/mailer", Version: "v1.0.0"}
)

const (
	fnParseAddress   = "net/mail.ParseAddress"
	fnConsumeComment = "net/mail.(*addrParser).consumeComment"
	fnMailerCheck    = "example.com/mailer.Check"
)

func stdlibFragment() Fragment {
	return Fragment{
		Component: stdlibKey,
		Module:    "std",
		Functions: []Function{
			yamlFn(fnParseAddress, "net/mail/message.go", 170),
			yamlFn(fnConsumeComment, "net/mail/message.go", 830),
		},
		InternalEdges: []gf.InternalEdge{
			{Caller: fnParseAddress, Callee: fnConsumeComment, Resolution: gf.ResolutionExact, MethodName: "consumeComment", CallSite: 172},
		},
	}
}

func mailerFragment() Fragment {
	return Fragment{
		Component: mailerKey,
		Module:    "example.com/mailer",
		Functions: []Function{yamlFn(fnMailerCheck, "mailer.go", 10)},
		ExternalCalls: []gf.ExternalCall{{
			Caller: fnMailerCheck, TargetSignature: fnParseAddress, Resolution: gf.ResolutionExact,
			MethodName: "ParseAddress", Arity: 1, CallSite: 12,
		}},
	}
}

func stdlibMailCard() *Card {
	return &Card{
		RuleID: "vuln.GO-2026-4986", Advisory: "GO-2026-4986", PURL: stdlibKey.Purl, Severity: "UNKNOWN",
		Affected: affected.Affected{Ranges: []affected.Range{{Type: affected.TypeSemver, Events: []affected.Event{{Introduced: "0"}, {Fixed: "1.25.10"}}}}},
		Targets:  []Target{{Function: fnParseAddress, Role: RoleRootCause}, {Function: fnConsumeComment, Role: RoleRootCause}},
	}
}

func stdlibInput(edges map[ComponentKey][]ComponentKey, calls ...appCall) Input {
	return Input{
		Dependencies: []appreach.Dependency{
			{Purl: mailerKey.Purl, Version: mailerKey.Version, Direct: true},
			{Purl: stdlibKey.Purl, Version: stdlibKey.Version, Direct: true},
		},
		Edges:     edges,
		Fragments: map[ComponentKey]Fragment{stdlibKey: stdlibFragment(), mailerKey: mailerFragment()},
		CallSites: appSites(calls...),
		Cards:     &CardSet{Cards: []*Card{stdlibMailCard()}},
	}
}

func TestAnalyzeGoStdlibThroughDependency(t *testing.T) {
	viaMailer := appCall{caller: "main.main", target: fnMailerCheck, line: 5}
	for _, tc := range []struct {
		name  string
		edges map[ComponentKey][]ComponentKey
		calls []appCall
		want  Verdict
	}{
		// mailer's go.mod requires nothing: no edge names the standard library.
		{name: "a dependency calls it", calls: []appCall{viaMailer}, want: Reachable},
		// Recorded edges that list other modules still leave it out.
		{name: "recorded edges", edges: map[ComponentKey][]ComponentKey{mailerKey: {}}, calls: []appCall{viaMailer}, want: Reachable},
		{name: "the application calls it", calls: []appCall{{caller: "main.main", target: fnParseAddress, line: 7}}, want: Reachable},
		{name: "nothing calls it", calls: []appCall{{caller: "main.main", target: "fmt.Println", line: 7}}, want: Unreachable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			v := only(t, mustAnalyze(t, stdlibInput(tc.edges, tc.calls...)))
			if v.Verdict != tc.want {
				t.Errorf("verdict = %+v, want %s", v, tc.want)
			}
		})
	}
}

// A dependency serves HTTP: it hands its handler to net/http, whose graph runs
// Handler.ServeHTTP on it. That graph cannot name the dependency's method (the
// standard library depends on nothing of the closure), so the handler is a
// name_only callback candidate: what it reaches reads unknown, never
// unreachable.
func TestAnalyzeGoStdlibCallsBackIntoDependency(t *testing.T) {
	const (
		fnListen    = "net/http.ListenAndServe"
		fnServe     = "example.com/mailer.(handler).ServeHTTP"
		fnStart     = "example.com/mailer.Start"
		fnServeConn = "net/http.(*conn).serve"
	)
	std := stdlibFragment()
	std.Functions = append(std.Functions, yamlFn(fnListen, "net/http/server.go", 3600), yamlFn(fnServeConn, "net/http/server.go", 1900))
	std.InternalEdges = append(std.InternalEdges, gf.InternalEdge{Caller: fnListen, Callee: fnServeConn, Resolution: gf.ResolutionExact, MethodName: "serve", CallSite: 3610})
	mailer := Fragment{
		Component: mailerKey,
		Module:    "example.com/mailer",
		Functions: []Function{yamlFn(fnStart, "mailer.go", 20), yamlFn(fnServe, "mailer.go", 30)},
		ExternalCalls: []gf.ExternalCall{
			{Caller: fnStart, TargetSignature: fnListen, Resolution: gf.ResolutionExact, MethodName: "ListenAndServe", Arity: 2, CallSite: 21},
			{Caller: fnServe, TargetSignature: fnParseAddress, Resolution: gf.ResolutionExact, MethodName: "ParseAddress", Arity: 1, CallSite: 31},
		},
	}
	in := stdlibInput(nil, appCall{caller: "main.main", target: fnStart, line: 5})
	in.Fragments = map[ComponentKey]Fragment{stdlibKey: std, mailerKey: mailer}
	v := only(t, mustAnalyze(t, in))
	if v.Verdict != Unknown {
		t.Errorf("verdict = %+v, want unknown", v)
	}
}
