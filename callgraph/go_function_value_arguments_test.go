// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// A function or method value passed to a function of the package that calls
// its parameter is reached from the function that passes it. The method value
// is taken inside a method reached through an interface.
func TestGoFunctionValueArgumentIsReached(t *testing.T) {
	t.Parallel()

	graph := buildGoCallbackGraph(t, `package main

import "example.com/zork"

func unwrap(b []byte) []byte { return zork.Plugh(b) }

func apply(f func([]byte) []byte, b []byte) []byte { return f(b) }

type Identity interface{ Unwrap(b []byte) []byte }

type plughIdentity struct{}

func (i *plughIdentity) Unwrap(b []byte) []byte { return apply(i.unwrap, b) }

func (i *plughIdentity) unwrap(b []byte) []byte { return zork.Xyzzy(b) }

func main() {
	apply(unwrap, nil)
	var id Identity = &plughIdentity{}
	id.Unwrap(nil)
}
`)
	checkCallbackEdges(t, graph, callbackCase{want: []string{
		"app.main -> app.unwrap",
		"app.main -> app.(*plughIdentity).Unwrap",
		"app.(*plughIdentity).Unwrap -> app.(*plughIdentity).unwrap",
	}})
}
