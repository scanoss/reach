// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "testing"

var rustNetlib = ComponentKey{Purl: "pkg:cargo/netlib", Version: "1.0.0"}

// rustNetlibFragment is a crate with a blocking and a non-blocking client of
// the same names, as reqwest 0.11's.
func rustNetlibFragment() Fragment {
	return Fragment{
		Component: rustNetlib, Module: "netlib", GraphAlgoVersion: GraphAlgoVersionRust,
		Functions: []Function{
			{Signature: "netlib::blocking.(Client).builder", ReturnType: "ClientBuilder"},
			{Signature: "netlib::blocking.(Client).new", ReturnType: "Self"},
			{Signature: "netlib::blocking.(Client).execute", ReturnType: "crate::Result<Response>"},
			{Signature: "netlib::blocking.(ClientBuilder).gzip", ReturnType: "ClientBuilder"},
			{Signature: "netlib::blocking.(ClientBuilder).timeout", ReturnType: "ClientBuilder"},
			{Signature: "netlib::blocking.(ClientBuilder).build", ReturnType: "crate::Result<Client>"},
			{Signature: "netlib::nonblocking.(Client).new", ReturnType: "Client"},
			{Signature: "netlib::nonblocking.(Client).execute", ReturnType: "impl Future<Output = crate::Result<Response>>"},
			{Signature: "netlib.generic", ReturnType: "T"},
		},
		CryptoOperations: []CryptoOperation{
			{Function: "netlib::blocking.(Client).execute", FindingID: "f-execute", RuleID: "rule.execute"},
			{Function: "netlib::blocking.(ClientBuilder).timeout", FindingID: "f-timeout", RuleID: "rule.timeout"},
			{Function: "netlib::nonblocking.(Client).execute", FindingID: "f-nonblocking", RuleID: "rule.nonblocking"},
		},
	}
}

func rustProject(calls ...ExternalCall) map[ComponentKey]Fragment {
	for i := range calls {
		calls[i].Caller, calls[i].Resolution = "main", ResolutionExact
	}
	return map[ComponentKey]Fragment{
		goApp: {
			Component: goApp, GraphAlgoVersion: GraphAlgoVersionRust,
			Functions: []Function{{Signature: "main"}}, ExternalCalls: calls,
		},
		rustNetlib: rustNetlibFragment(),
	}
}

// xh 0.9's client, as a crate-root main's graph records it:
//
//	let mut client = Client::builder().gzip(true);  // 3
//	client = client.gzip(false);                    // 5
//	let client = client.build()?;                   // 7
//	client.execute(request)?;                       // 9
//
// The chain's second link is keyed on the type the chain starts from, and
// every call on client in main's own module. Each link's receiver is typed
// from what the one before it returns: execute runs the blocking client's
// own, and neither the builder method main never calls nor the other
// module's client of the same name is reached.
func TestStitch_RustBuilderChainTypesTheBuiltClient(t *testing.T) {
	t.Parallel()
	got := verdictsOf(t, goApp, rustNetlib, rustProject(
		ExternalCall{TargetSignature: "netlib::blocking.(Client).builder", MethodName: "builder", ChainID: "40", Raw: "Client::builder", CallSite: 3},
		ExternalCall{TargetSignature: "netlib::blocking.(Client).gzip", MethodName: "gzip", ChainID: "40", Raw: "Client::builder().gzip", AssignedVar: "client", CallSite: 3},
		ExternalCall{TargetSignature: "gzip", MethodName: "gzip", ReceiverVar: "client", AssignedVar: "client", CallSite: 5},
		ExternalCall{TargetSignature: "build", MethodName: "build", ReceiverVar: "client", AssignedVar: "client", CallSite: 7},
		ExternalCall{TargetSignature: "execute", MethodName: "execute", ReceiverVar: "client", CallSite: 9},
	))
	wantVerdict(t, got, "f-execute", ReachabilityReachable, "")
	wantNoRoute(t, got, "f-timeout")
	wantNoRoute(t, got, "f-nonblocking")
}

// A local bound to two clients that both have the called method may hold
// either where it is called, as an inner block's shadowing binding the graph
// cannot see makes it: the call reads unknown, never one of them reachable.
// A value whose function returns a type parameter types nothing.
func TestStitch_RustTypedReceiverKeepsAmbiguityUnknown(t *testing.T) {
	t.Parallel()
	got := verdictsOf(t, goApp, rustNetlib, rustProject(
		ExternalCall{TargetSignature: "netlib::blocking.(Client).new", MethodName: "new", AssignedVar: "client", CallSite: 3},
		ExternalCall{TargetSignature: "netlib::nonblocking.(Client).new", MethodName: "new", AssignedVar: "client", CallSite: 5},
		ExternalCall{TargetSignature: "execute", MethodName: "execute", ReceiverVar: "client", CallSite: 7},
	))
	wantVerdict(t, got, "f-execute", ReachabilityUnknown, UnresolvedReasonDispatch)
	wantVerdict(t, got, "f-nonblocking", ReachabilityUnknown, UnresolvedReasonDispatch)

	got = verdictsOf(t, goApp, rustNetlib, rustProject(
		ExternalCall{TargetSignature: "netlib.generic", MethodName: "generic", AssignedVar: "value", CallSite: 3},
		ExternalCall{TargetSignature: "timeout", MethodName: "timeout", ReceiverVar: "value", CallSite: 4},
	))
	wantNoRoute(t, got, "f-timeout")
}

func TestRustCallsWith(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		text, fn string
		want     bool
	}{
		{"Client::builder()", "Client::builder", true},
		{"client\n    .request(method, url.clone())", "client\n    .request", true},
		{"Vec::<u8>::with_capacity(8)", "Vec::<u8>::with_capacity", true},
		{"parse::<u32>(text)", "parse", true},
		{"Client::builder().gzip(true)", "Client::builder", false},
		{"Client::builder_x()", "Client::builder", false},
	} {
		if got := rustCallsWith(c.text, c.fn); got != c.want {
			t.Errorf("rustCallsWith(%q, %q) = %v, want %v", c.text, c.fn, got, c.want)
		}
	}
	for raw, want := range map[string]string{
		"client.send().await?.text": "client.send()", "Client::builder().gzip": "Client::builder()",
	} {
		method := raw[len(raw)-4:]
		if got, ok := rustReceiverText(raw, method); !ok || got != want {
			t.Errorf("rustReceiverText(%q) = %q, %v; want %q", raw, got, ok, want)
		}
	}
}
