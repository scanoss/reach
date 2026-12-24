// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// Registrations on a value another module declares. An application builds
// its app in one file and adds the routes in others:
//
//	app = Flask(__name__)          # shop/__init__.py
//
//	from shop import app           # shop/views.py
//	@app.route("/")
//	def index(): ...
//
// Parsing shop/views.py alone cannot tell what app is, so the file records
// what it needs to know (receiverRef), every module records what the values
// it declares come from (valueOrigin), and the build puts the two together.

// valueRef names a value of a module: app of shop.
type valueRef struct {
	Module, Name string
}

// valueOrigin is what a module-level value comes from: a type or function of
// a package (flask.Flask), or a value of another module.
type valueOrigin struct {
	Package string
	Ref     valueRef
	// Prefix is the literal path prefix the router was built with. Prefixed
	// says it was built with one; an empty Prefix is then not a literal.
	Prefix   string
	Prefixed bool
}

// receiverRef is a registration or a decorator on a value of another module.
type receiverRef struct {
	Value    valueRef
	Language string
	Shape    entrypoints.Shape
	// Name is the method called on the value, or the decorator's name.
	Name string
	// HasPath says the registration names a path (registration_call only).
	HasPath bool
}

// receiverDepth bounds how many modules a value is followed through.
const receiverDepth = 8

// resolveReceiverRefs settles the refs whose Receiver is a value of another
// module: it gives each the mark of the catalog entry that value's origin
// matches, and drops the ones that match none. pythonRoots are the root
// modules the project's own Python modules are keyed under.
func resolveReceiverRefs(graph *CallGraph, refs []EntryRef, pythonRoots []string) []EntryRef {
	out := refs[:0:0]
	for i := range refs {
		ref := refs[i]
		if ref.Receiver == (receiverRef{}) {
			out = append(out, ref)
			continue
		}
		pkg, origin := graph.valueOriginOf(&ref.Receiver, pythonRoots)
		entry, ok := entryCatalog().Match(ref.Receiver.Language, ref.Receiver.Shape, pkg, "", ref.Receiver.Name)
		if !ok || (ref.Receiver.Shape == entrypoints.ShapeRegistrationCall && entry.Path == entrypoints.PathRequired && !ref.Receiver.HasPath) {
			continue
		}
		mark := catalogEntryMark(&entry)
		mark.Route, mark.HTTP = ref.Mark.Route, ref.Mark.HTTP
		switch {
		case origin.Prefixed && origin.Prefix == "":
			mark.Route = ""
		case origin.Prefixed && mark.Route != "":
			mark.Route = joinRoute(origin.Prefix, mark.Route)
		}
		ref.Mark, ref.Receiver = mark, receiverRef{}
		out = append(out, ref)
	}
	return out
}

// valueOriginOf follows a value through the modules that re-export it to the
// package it comes from.
func (g *CallGraph) valueOriginOf(receiver *receiverRef, pythonRoots []string) (string, valueOrigin) {
	if receiver.Language == entryLanguagePython {
		return g.pythonOriginOf(receiver.Value, pythonRoots)
	}
	value := receiver.Value
	for range receiverDepth {
		origin, ok := g.valueOrigins[value]
		if !ok {
			// app.get for const app = require('./app') reads a property of the
			// default export when the module exports nothing named get.
			origin, ok = g.valueOrigins[valueRef{Module: value.Module, Name: nodeDefaultKeyword}]
		}
		if !ok || origin.Package != "" {
			return origin.Package, origin
		}
		value = origin.Ref
	}
	return "", valueOrigin{}
}

// pythonOriginOf is valueOriginOf for a dotted path. A path no module of the
// project declares is a package's.
func (g *CallGraph) pythonOriginOf(value valueRef, roots []string) (string, valueOrigin) {
	var built valueOrigin
	for range receiverDepth {
		origin, rest, ok := g.pythonValueOrigin(value, roots)
		if !ok {
			break
		}
		if origin.Prefixed {
			built = origin
		}
		value = pythonValueRef(strings.TrimPrefix(origin.Ref.Module+"."+origin.Ref.Name, ".") + rest)
	}
	return strings.TrimPrefix(value.Module+"."+value.Name, "."), built
}

// pythonValueOrigin finds the module-level value a dotted path denotes, and
// the attributes read from it: shop.app.cli is .cli of app of shop. A
// module matches as spelled or under a root module the project's modules
// are keyed under.
func (g *CallGraph) pythonValueOrigin(value valueRef, roots []string) (valueOrigin, string, bool) {
	full := value.Module + "." + value.Name
	for end := len(full); end > 0; end = strings.LastIndex(full[:end], ".") {
		dot := strings.LastIndex(full[:end], ".")
		if dot <= 0 {
			break
		}
		ref := valueRef{Module: full[:dot], Name: full[dot+1 : end]}
		if origin, ok := g.valueOrigins[ref]; ok {
			return origin, full[end:], true
		}
		for _, root := range roots {
			if origin, ok := g.valueOrigins[valueRef{Module: root + "." + ref.Module, Name: ref.Name}]; ok {
				return origin, full[end:], true
			}
		}
	}
	return valueOrigin{}, "", false
}
