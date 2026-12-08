// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"sort"
	"strings"
)

// stitch_go_stdlib_callbacks.go keeps a method the Go standard library calls
// back from reading unreachable:
//
//	io.Copy(dst, conn)           // runs conn.Read: io.Reader
//	json.Unmarshal(data, &hdr)   // runs (*Key).UnmarshalJSON for a field of hdr
//
// No graph holds the standard library, and no call any graph holds names the
// method, so the method and everything it calls read as never run (oracle:
// go-proxyproto GHSA-xcf7-q56x-78gh, go-jose GO-2020-0010). The language's own
// interfaces are what the standard library calls through, so they are the
// knowledge this needs: a call into a package below that calls back gets, as
// name_only candidates, the methods implementing one of the interfaces that
// package calls, in the caller's component and the components it depends on
// (where the values it passes come from). A name_only edge is never traversed:
// a target behind it reads unknown (the analysis could not decide), never
// reachable and never unreachable. Which value reaches the standard library is
// not tracked, so a candidate is any method of the right name and arity.

// goCallbackMethod is a method of a standard library interface, by name and
// parameter count (the receiver not counted).
type goCallbackMethod struct {
	name   string
	params int
}

var (
	goIOCallbacks = []goCallbackMethod{
		{"Read", 1}, {"Write", 1}, {"ReadFrom", 1}, {"WriteTo", 1}, {"Close", 0},
		{"ReadByte", 0}, {"ReadRune", 0}, {"WriteString", 1}, {"ReadAt", 2}, {"Seek", 2},
	}
	goFormatCallbacks = []goCallbackMethod{
		{"String", 0}, {"Error", 0}, {"GoString", 0}, {"Format", 2},
	}
	goTextCallbacks = []goCallbackMethod{
		{"MarshalText", 0}, {"UnmarshalText", 1},
	}
	goBinaryCallbacks = []goCallbackMethod{
		{"MarshalBinary", 0}, {"UnmarshalBinary", 1},
	}
	goSortCallbacks = []goCallbackMethod{
		{"Len", 0}, {"Less", 2}, {"Swap", 2},
	}
	goErrorCallbacks = []goCallbackMethod{
		{"Error", 0}, {"Unwrap", 0}, {"Is", 1}, {"As", 1},
	}
)

func goCallbacks(sets ...[]goCallbackMethod) []goCallbackMethod {
	var out []goCallbackMethod
	for _, s := range sets {
		out = append(out, s...)
	}
	return out
}

// goStdlibCallbacks is, per standard library package, the interface methods
// its functions and methods call on the values they are given.
var goStdlibCallbacks = map[string][]goCallbackMethod{
	"io":             goIOCallbacks,
	"io/ioutil":      goIOCallbacks,
	"bufio":          goIOCallbacks,
	"fmt":            goCallbacks(goIOCallbacks, goFormatCallbacks),
	"log":            goCallbacks(goIOCallbacks, goFormatCallbacks),
	"log/slog":       goCallbacks(goIOCallbacks, goFormatCallbacks, goTextCallbacks, []goCallbackMethod{{"LogValue", 0}, {"Handle", 2}, {"Enabled", 2}}),
	"errors":         goErrorCallbacks,
	"sort":           goSortCallbacks,
	"container/heap": goCallbacks(goSortCallbacks, []goCallbackMethod{{"Push", 1}, {"Pop", 0}}),
	"encoding/json":  goCallbacks(goIOCallbacks, goTextCallbacks, []goCallbackMethod{{"MarshalJSON", 0}, {"UnmarshalJSON", 1}}),
	"encoding/xml": goCallbacks(goIOCallbacks, goTextCallbacks, []goCallbackMethod{
		{"MarshalXML", 2}, {"UnmarshalXML", 2}, {"MarshalXMLAttr", 1}, {"UnmarshalXMLAttr", 1},
	}),
	"encoding/gob":    goCallbacks(goIOCallbacks, goBinaryCallbacks, []goCallbackMethod{{"GobEncode", 0}, {"GobDecode", 1}}),
	"encoding/binary": goCallbacks(goIOCallbacks, goBinaryCallbacks),
	"encoding/base64": goIOCallbacks,
	"encoding/hex":    goIOCallbacks,
	"encoding/pem":    goIOCallbacks,
	"encoding/csv":    goIOCallbacks,
	"compress/gzip":   goIOCallbacks,
	"compress/flate":  goIOCallbacks,
	"compress/zlib":   goIOCallbacks,
	"archive/tar":     goIOCallbacks,
	"archive/zip":     goIOCallbacks,
	"crypto/tls":      goIOCallbacks,
	"mime/multipart":  goIOCallbacks,
	"net/http": goCallbacks(goIOCallbacks, []goCallbackMethod{
		{"ServeHTTP", 2}, {"RoundTrip", 1}, {"Header", 0}, {"WriteHeader", 1},
	}),
	"net/http/httptest": goCallbacks(goIOCallbacks, []goCallbackMethod{{"ServeHTTP", 2}}),
	"database/sql":      {{"Scan", 1}, {"Value", 0}},
	"text/template":     goCallbacks(goIOCallbacks, goFormatCallbacks),
	"html/template":     goCallbacks(goIOCallbacks, goFormatCallbacks),
}

// goStdlibPackage is the standard library package a Go function key names,
// or "" for a key outside it: `encoding/json.Unmarshal`,
// `encoding/json.(*Decoder).Decode` -> "encoding/json". A module path has a
// dot in its first element; a standard library path never does.
func goStdlibPackage(key string) string {
	end := strings.Index(key, ".(")
	if end < 0 {
		end = strings.LastIndex(key, ".")
	}
	if end <= 0 {
		return ""
	}
	pkg := key[:end]
	if first, _, _ := strings.Cut(pkg, "/"); strings.Contains(first, ".") {
		return ""
	}
	return pkg
}

// goStdlibCallbackCandidates wraps resolve for a Go component: an external
// call into a standard library package of goStdlibCallbacks that finds no
// declaration in the closure takes the methods its package calls back as
// name_only candidates, in scope (the caller's component and its dependency
// closure).
func goStdlibCallbackCandidates(resolve edgeResolver, functionsByNode map[graphNode]*Function, scope []ComponentKey) edgeResolver {
	inScope := componentSet(scope)
	// The methods of the scope by name, built once per component.
	var methods map[string][]graphNode
	index := func() {
		methods = make(map[string][]graphNode)
		for node := range functionsByNode {
			if !inScope[node.Component] {
				continue
			}
			_, local, ok := splitFunctionKey(node.Function)
			if !ok {
				continue
			}
			if i := strings.IndexAny(local, "#$"); i >= 0 {
				local = local[:i]
			}
			methods[local] = append(methods[local], node)
		}
		for k := range methods {
			sort.Slice(methods[k], func(i, j int) bool {
				if methods[k][i].Component != methods[k][j].Component {
					return componentKeyLess(methods[k][i].Component, methods[k][j].Component)
				}
				return methods[k][i].Function < methods[k][j].Function
			})
		}
	}
	return func(e callEdge) edgeTargets {
		targets := resolve(e)
		if len(targets.nodes) > 0 || e.internal {
			return targets
		}
		callbacks := goStdlibCallbacks[goStdlibPackage(e.target)]
		if len(callbacks) == 0 {
			return targets
		}
		if methods == nil {
			index()
		}
		var out []graphNode
		seen := make(map[graphNode]bool)
		for _, cb := range callbacks {
			for _, node := range methods[cb.name] {
				if seen[node] || !goParamCountMatches(functionsByNode[node], cb.params) {
					continue
				}
				seen[node] = true
				out = append(out, node)
			}
		}
		if len(out) == 0 {
			return targets
		}
		return edgeTargets{nodes: out, nameOnly: true}
	}
}

// goParamCountMatches reports whether fn declares params parameters. A
// function whose parameters the fragment does not list matches: an extra
// candidate only widens what reads unknown.
func goParamCountMatches(fn *Function, params int) bool {
	if fn == nil {
		return true
	}
	if len(fn.ParameterTypes) > 0 {
		return len(fn.ParameterTypes) == params
	}
	sig := fn.CanonicalSignature
	open := strings.Index(sig, "(")
	if open < 0 {
		return true
	}
	depth := 0
	for i := open; i < len(sig); i++ {
		switch sig[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth == 0 {
				inner := strings.TrimSpace(sig[open+1 : i])
				if inner == "" {
					return params == 0
				}
				return goTopLevelCommas(inner)+1 == params
			}
		}
	}
	return true
}

// goTopLevelCommas counts the commas of a Go parameter list outside nested
// brackets (`func(int, int) bool` is one parameter).
func goTopLevelCommas(list string) int {
	n, depth := 0, 0
	for i := 0; i < len(list); i++ {
		switch list[i] {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				n++
			}
		}
	}
	return n
}
