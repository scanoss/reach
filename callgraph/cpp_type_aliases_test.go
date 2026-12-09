// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// A receiver whose type is written as an alias (`using A = T;`, `typedef T
// A;`, at file, namespace or class scope, an alias of an alias and of a
// smart pointer included) is typed as the aliased class: a project class's
// call resolves to its definition, and a dependency's is keyed on the
// aliased type as the alias writes it.
func TestResolveCPPCalls_TypeAliasReceivers(t *testing.T) {
	t.Parallel()

	graph := buildCPPProject(t, map[string]string{
		"src/app.cc": `#include <memory>
#include <zz/stream.h>
namespace app {
class Exchange { public: void nonce(int n); };
void Exchange::nonce(int n) { fill(n); }
using Ex = Exchange;
}
typedef app::Ex Ex2;
using ExPtr = std::unique_ptr<app::Exchange>;
using Src = zz::Stream;
typedef zz::Stream *SrcPtr;
void project(app::Ex* a, Ex2& b, ExPtr c) { a->nonce(1); b.nonce(2); c->nonce(3); }
void dependency(Src* s, SrcPtr p) { s->read(1); p->read(2); }
`,
	})
	project := "proj/src.project"
	for _, raw := range []string{"a->nonce", "b.nonce", "c->nonce"} {
		if call := cppCallOf(t, graph, project, raw); call.Callee.String() != "proj/src.(app::Exchange).nonce" {
			t.Errorf("%s callee = %s, want app::Exchange::nonce", raw, call.Callee.String())
		}
	}
	for _, raw := range []string{"s->read", "p->read"} {
		if call := cppCallOf(t, graph, "proj/src.dependency", raw); call.Callee.Type != "zz::Stream" {
			t.Errorf("%s callee type = %q, want zz::Stream", raw, call.Callee.Type)
		}
	}
}
