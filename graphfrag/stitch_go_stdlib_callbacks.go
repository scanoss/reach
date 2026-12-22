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
// Without a graph of the standard library no call any graph holds names the
// method, and the standard library's own graph (pkg:golang/stdlib) cannot name
// a method of the code that calls it; either way the method and everything it
// calls would read as never run (oracle:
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

// goStdlibCallbackEntry is what one standard library package calls back:
// the interface methods, and the functions and methods of the package that
// take the values they are called on. A nil funcs is the whole package: most
// of io's or fmt's API takes a reader, a writer or an operand to format.
type goStdlibCallbackEntry struct {
	methods []goCallbackMethod
	funcs   map[string]bool
}

func goEntry(methods ...[]goCallbackMethod) goStdlibCallbackEntry {
	return goStdlibCallbackEntry{methods: goCallbacks(methods...)}
}

// only narrows an entry to the named functions and methods of its package.
// `binary.BigEndian.PutUint16(b, v)` and `base64.StdEncoding.EncodeToString
// (b)` take bytes and call nothing back; only binary.Read and binary.Write
// take an io.Reader or io.Writer. Keyed by the package alone, every such call
// gave name_only edges to every Read, Write and Close of the program
// (go-proxyproto GHSA-xcf7-q56x-78gh: a package variable's PutUint16 led to
// (*Conn).Read).
func (e goStdlibCallbackEntry) only(names ...string) goStdlibCallbackEntry {
	e.funcs = make(map[string]bool, len(names))
	for _, n := range names {
		e.funcs[n] = true
	}
	return e
}

// goStdlibCallbacks is, per standard library package, the interface methods
// its functions and methods call on the values they are given.
var goStdlibCallbacks = map[string]goStdlibCallbackEntry{
	"io":             goEntry(goIOCallbacks),
	"io/ioutil":      goEntry(goIOCallbacks),
	"bufio":          goEntry(goIOCallbacks),
	"fmt":            goEntry(goIOCallbacks, goFormatCallbacks),
	"log":            goEntry(goIOCallbacks, goFormatCallbacks),
	"log/slog":       goEntry(goIOCallbacks, goFormatCallbacks, goTextCallbacks, []goCallbackMethod{{"LogValue", 0}, {"Handle", 2}, {"Enabled", 2}}),
	"errors":         goEntry(goErrorCallbacks).only("Is", "As", "Unwrap", "Join"),
	"sort":           goEntry(goSortCallbacks).only("Sort", "Stable", "IsSorted", "Reverse"),
	"container/heap": goEntry(goSortCallbacks, []goCallbackMethod{{"Push", 1}, {"Pop", 0}}),
	"encoding/json":  goEntry(goIOCallbacks, goTextCallbacks, []goCallbackMethod{{"MarshalJSON", 0}, {"UnmarshalJSON", 1}}),
	"encoding/xml": goEntry(goIOCallbacks, goTextCallbacks, []goCallbackMethod{
		{"MarshalXML", 2}, {"UnmarshalXML", 2}, {"MarshalXMLAttr", 1}, {"UnmarshalXMLAttr", 1},
	}),
	"encoding/gob":    goEntry(goIOCallbacks, goBinaryCallbacks, []goCallbackMethod{{"GobEncode", 0}, {"GobDecode", 1}}),
	"encoding/binary": goEntry(goIOCallbacks, goBinaryCallbacks).only("Read", "Write", "ReadUvarint", "ReadVarint"),
	"encoding/base64": goEntry(goIOCallbacks).only("NewEncoder", "NewDecoder"),
	"encoding/base32": goEntry(goIOCallbacks).only("NewEncoder", "NewDecoder"),
	"encoding/hex":    goEntry(goIOCallbacks).only("NewEncoder", "NewDecoder", "Dumper"),
	"encoding/pem":    goEntry(goIOCallbacks).only("Encode"),
	// A csv Reader or Writer calls the io value it was made with from its
	// own methods.
	"encoding/csv":   goEntry(goIOCallbacks).only("NewReader", "NewWriter", "Read", "ReadAll", "Write", "WriteAll", "Flush"),
	"compress/gzip":  goEntry(goIOCallbacks),
	"compress/flate": goEntry(goIOCallbacks),
	"compress/zlib":  goEntry(goIOCallbacks),
	"archive/tar":    goEntry(goIOCallbacks),
	"archive/zip":    goEntry(goIOCallbacks),
	"crypto/tls":     goEntry(goIOCallbacks),
	"mime/multipart": goEntry(goIOCallbacks),
	"net/http": goEntry(goIOCallbacks, []goCallbackMethod{
		{"ServeHTTP", 2}, {"RoundTrip", 1}, {"Header", 0}, {"WriteHeader", 1},
	}),
	"net/http/httptest": goEntry(goIOCallbacks, []goCallbackMethod{{"ServeHTTP", 2}}),
	"database/sql":      goEntry([]goCallbackMethod{{"Scan", 1}, {"Value", 0}}),
	"text/template":     goEntry(goIOCallbacks, goFormatCallbacks),
	"html/template":     goEntry(goIOCallbacks, goFormatCallbacks),
}

// goStdlibCallbacksFor is what a call of key, a standard library function or
// method, calls back; nil for one that calls nothing back.
func goStdlibCallbacksFor(key string) []goCallbackMethod {
	entry, ok := goStdlibCallbacks[goStdlibPackage(key)]
	if !ok {
		return nil
	}
	if entry.funcs != nil && !entry.funcs[key[strings.LastIndex(key, ".")+1:]] {
		return nil
	}
	return entry.methods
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

// goStdlibCallbackHubPrefix marks a synthetic hub node in the name_only edge
// map that fans one component's calls to a standard library package out to
// that package's callback candidates in scope. Without a hub, every call site
// to fmt.*, io.* or encoding/json.* duplicates every matching method in scope
// into nameOnly[caller], blowing up memory and time quadratically on large Go
// dependency closures.
const goStdlibCallbackHubPrefix = "\x00go-stdlib-callback:"

// isGoStdlibCallbackHub reports whether node is a synthetic callback hub.
func isGoStdlibCallbackHub(node graphNode) bool {
	return strings.HasPrefix(node.Function, goStdlibCallbackHubPrefix)
}

// goCallbackAritiesByName maps each callback method name appearing in
// goStdlibCallbacks to the distinct parameter counts checked for it.
var goCallbackAritiesByName = func() map[string][]int {
	seen := make(map[goCallbackMethod]bool)
	out := make(map[string][]int)
	for _, entry := range goStdlibCallbacks {
		for _, cb := range entry.methods {
			if seen[cb] {
				continue
			}
			seen[cb] = true
			out[cb.name] = append(out[cb.name], cb.params)
		}
	}
	return out
}()

// goCallbackMethodIndex indexes, once per stitch, the functions in the
// closure whose method name and parameter count match a goStdlibCallbacks
// entry, sorted in deterministic node order.
type goCallbackMethodIndex map[goCallbackMethod][]graphNode

func indexGoCallbackMethods(functionsByNode map[graphNode]*Function) goCallbackMethodIndex {
	idx := make(goCallbackMethodIndex)
	for node, fn := range functionsByNode {
		_, local, ok := splitFunctionKey(node.Function)
		if !ok {
			continue
		}
		if i := strings.IndexAny(local, "#$"); i >= 0 {
			local = local[:i]
		}
		arities, wanted := goCallbackAritiesByName[local]
		if !wanted {
			continue
		}
		for _, params := range arities {
			if goParamCountMatches(fn, params) {
				cb := goCallbackMethod{name: local, params: params}
				idx[cb] = append(idx[cb], node)
			}
		}
	}
	for cb, nodes := range idx {
		sort.Slice(nodes, func(i, j int) bool {
			if nodes[i].Component != nodes[j].Component {
				return componentKeyLess(nodes[i].Component, nodes[j].Component)
			}
			return nodes[i].Function < nodes[j].Function
		})
		idx[cb] = nodes
	}
	return idx
}

type goStdlibCallbackHub struct {
	hub   graphNode
	comps []ComponentKey
	empty bool
}

// goStdlibCallbackCandidates wraps resolve for a Go component: an external
// call into a standard library package of goStdlibCallbacks takes the methods
// its package calls back as name_only candidates, in scope (the caller's
// component and its dependency closure), routed through one synthetic hub
// node per (component, stdlib package) in nameOnly so each call site adds a
// single edge instead of duplicating every candidate method.
func goStdlibCallbackCandidates(
	resolve edgeResolver,
	component ComponentKey,
	callbackMethods goCallbackMethodIndex,
	scope []ComponentKey,
	nameOnly map[graphNode][]adjacencyEdge,
) edgeResolver {
	inScope := componentSet(scope)
	hubs := make(map[string]goStdlibCallbackHub)

	hubFor := func(pkg string, callbacks []goCallbackMethod) goStdlibCallbackHub {
		if cached, ok := hubs[pkg]; ok {
			return cached
		}
		var out []graphNode
		seen := make(map[graphNode]bool)
		for _, cb := range callbacks {
			for _, node := range callbackMethods[cb] {
				if !inScope[node.Component] || seen[node] {
					continue
				}
				seen[node] = true
				out = append(out, node)
			}
		}
		if len(out) == 0 {
			h := goStdlibCallbackHub{empty: true}
			hubs[pkg] = h
			return h
		}
		hub := graphNode{Component: component, Function: goStdlibCallbackHubPrefix + pkg}
		edges := make([]adjacencyEdge, len(out))
		for i, target := range out {
			edges[i] = adjacencyEdge{target: target, resolution: ResolutionNameOnly}
		}
		nameOnly[hub] = edges
		h := goStdlibCallbackHub{hub: hub, comps: candidateComponents(out)}
		hubs[pkg] = h
		return h
	}

	return func(e callEdge) edgeTargets {
		targets := resolve(e)
		if e.internal || (targets.nameOnly && len(targets.nodes) > 0) {
			return targets
		}
		callbacks := goStdlibCallbacksFor(e.target)
		if len(callbacks) == 0 {
			return targets
		}
		// The closure holds the standard library (pkg:golang/stdlib): the call
		// runs its declaration, and what that calls back runs too. Its graph
		// cannot name a method of the caller's closure, which the standard
		// library does not depend on, so the callbacks stay name_only
		// candidates beside the traversed edge.
		resolved := len(targets.nodes) > 0
		h := hubFor(goStdlibPackage(e.target), callbacks)
		if h.empty {
			return targets
		}
		hubSlice := []graphNode{h.hub}
		if resolved {
			targets.alsoNameOnly = hubSlice
			return targets
		}
		return edgeTargets{nodes: hubSlice, nameOnly: true, candidateComponents: h.comps}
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
