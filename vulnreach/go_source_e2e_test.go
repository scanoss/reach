// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The Go source end-to-end tests build a library and an application from real
// Go source the way the client's reach command does (the library as its own
// project, the application typed by the library's source), stitch them and
// read the verdict of one card on one library method. They pin verdicts that
// the executable oracle (scanoss/vuln_rules, docs/ORACLE.md) found wrong: a
// test that ran the target while reach said unreachable.

const (
	goLibModule  = "example.com/lib"
	goLibVersion = "v1.0.0"
	goAppModule  = "example.com/app"
)

var goLibKey = ComponentKey{Purl: "pkg:golang/" + goLibModule, Version: goLibVersion}

func writeGoTree(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func buildGoGraph(t *testing.T, dir, module string, roots []callgraph.GoSourceRoot) *callgraph.CallGraph {
	t.Helper()
	parser := callgraph.NewParserForEcosystem(fragbuild.EcosystemGo)
	builder := callgraph.NewBuilderForEcosystem(fragbuild.EcosystemGo, parser)
	builder.SetTypeResolver(callgraph.NewGoSourceTypeResolver(roots))
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

// goSourceVerdict builds lib (module example.com/lib) and app (example.com/app,
// importing it) and returns the verdict of a card whose only target is target.
func goSourceVerdict(t *testing.T, lib, app map[string]string, target string) AdvisoryVerdict {
	t.Helper()
	return goSourceVerdictAt(t, t.TempDir(), lib, app, target)
}

// goSourceVerdictAt is goSourceVerdict with the sources written under root.
func goSourceVerdictAt(t *testing.T, root string, lib, app map[string]string, target string) AdvisoryVerdict {
	t.Helper()
	libDir := filepath.Join(root, "lib")
	appDir := filepath.Join(root, "app")
	lib["go.mod"] = "module " + goLibModule + "\n\ngo 1.22\n"
	app["go.mod"] = "module " + goAppModule + "\n\ngo 1.22\n\nrequire " + goLibModule + " " + goLibVersion + "\n"
	writeGoTree(t, libDir, lib)
	writeGoTree(t, appDir, app)

	libExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildGoGraph(t, libDir, goLibModule, nil),
		Ecosystem: fragbuild.EcosystemGo, RootModule: goLibModule, ProjectRoot: libDir,
	})
	appExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildGoGraph(t, appDir, goAppModule, []callgraph.GoSourceRoot{{Dir: libDir, Module: goLibModule}}),
		Ecosystem: fragbuild.EcosystemGo, RootModule: goAppModule, ProjectRoot: appDir,
	})
	card := &Card{
		RuleID: RuleIDPrefix + "GO-TEST-1", Advisory: "GO-TEST-1", PURL: goLibKey.Purl,
		Affected: affected.Affected{Ranges: []affected.Range{{Type: affected.TypeSemver, Events: []affected.Event{{Introduced: "0"}, {Fixed: "1.1.0"}}}}},
		Targets:  []Target{{Function: target, Role: RoleRootCause}},
	}
	return only(t, mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{{Purl: goLibKey.Purl, Version: goLibKey.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{goLibKey: libExport.ToFragment(goLibKey)},
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: []*Card{card}},
	}))
}

// reachedOrUndecided fails a verdict that tells the user the target is not
// called: the application calls it.
func reachedOrUndecided(t *testing.T, v AdvisoryVerdict) {
	t.Helper()
	switch v.Verdict {
	case Reachable, Conditional, Unknown:
	default:
		t.Fatalf("verdict %s (%s), want reachable, conditional or unknown: the application calls the target; %+v", v.Verdict, v.Reason, v)
	}
}

const goPointPkg = `package lib

type Point struct{ x int }

func NewPoint() *Point { return &Point{x: 1} }

// MultiScalarMult has a pointer receiver.
func (v *Point) MultiScalarMult(s []int, p []*Point) *Point {
	for i := range s {
		v.x += s[i] * p[i].x
	}
	return v
}

// Bytes has a value receiver.
func (v Point) Bytes() []byte { return []byte{byte(v.x)} }
`

// A pointer-receiver method called on an addressable value (`var p T; p.M()`,
// `c := T{}; c.M()`) is the call Go writes as (&p).M(): the method of *T runs.
// The oracle found it unreachable in edwards25519 GO-2026-4503 (`var p Point;
// p.MultiScalarMult`) and helm GHSA-jm56-5h66-w453 (`c := ChartDownloader{…};
// c.ResolveChartVersion`), while `new(T)` and `&T{}` were conditional.
func TestGoSourcePointerReceiverOnAddressableValue(t *testing.T) {
	const target = goLibModule + ".(*Point).MultiScalarMult"
	cases := map[string]string{
		"var declaration": `package main

import "example.com/lib"

func main() {
	var p lib.Point
	p.MultiScalarMult([]int{1}, []*lib.Point{lib.NewPoint()})
}
`,
		"composite literal": `package main

import "example.com/lib"

func main() {
	c := lib.Point{}
	c.MultiScalarMult([]int{1}, []*lib.Point{lib.NewPoint()})
}
`,
		"pointer, the control": `package main

import "example.com/lib"

func main() {
	p := new(lib.Point)
	p.MultiScalarMult([]int{1}, []*lib.Point{lib.NewPoint()})
}
`,
	}
	for name, app := range cases {
		t.Run(name, func(t *testing.T) {
			reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"point.go": goPointPkg}, map[string]string{"main.go": app}, target))
		})
	}

	// The reverse spelling: a value-receiver method called through a pointer.
	t.Run("value receiver through a pointer", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	p := lib.NewPoint()
	_ = p.Bytes()
	q := &lib.Point{}
	_ = q.Bytes()
}
`
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"point.go": goPointPkg}, map[string]string{"main.go": app}, goLibModule+".(Point).Bytes"))
	})

	// Not called at all: still unreachable, so the fix does not just widen.
	t.Run("not called", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	var p lib.Point
	_ = p.Bytes()
}
`
		v := goSourceVerdict(t, map[string]string{"point.go": goPointPkg}, map[string]string{"main.go": app}, target)
		if v.Verdict != Unreachable {
			t.Fatalf("verdict %s (%s), want unreachable: nothing calls MultiScalarMult", v.Verdict, v.Reason)
		}
	})
}

const goConnPkg = `package lib

import (
	"bufio"
	"net"
)

type Conn struct {
	conn net.Conn
	br   *bufio.Reader
	done bool
}

func NewConn(c net.Conn) *Conn { return &Conn{conn: c} }

// Read is io.Reader's method: the standard library calls it.
func (p *Conn) Read(b []byte) (int, error) {
	if p.br == nil {
		p.br = bufio.NewReader(p.conn)
	}
	if !p.done {
		p.done = true
		if err := p.readHeader(); err != nil {
			return 0, err
		}
	}
	return p.br.Read(b)
}

func (p *Conn) readHeader() error {
	_, err := p.br.Peek(16)
	return err
}
`

const goKeyPkg = `package lib

import "encoding/json"

type Key struct{ X []byte }

type raw struct{ X []byte }

// UnmarshalJSON is json.Unmarshaler's method: encoding/json calls it.
func (k *Key) UnmarshalJSON(data []byte) error {
	var r raw
	if err := json.Unmarshal(data, &r); err != nil {
		return err
	}
	return r.ecPublicKey(k)
}

func (r raw) ecPublicKey(k *Key) error {
	k.X = r.X
	return nil
}

type header struct{ JWK *Key }

// Parse decodes a header; the key is decoded by encoding/json, through
// Key.UnmarshalJSON, never by a call Parse writes.
func Parse(data []byte) (*Key, error) {
	var h header
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, err
	}
	return h.JWK, nil
}
`

// The standard library calls a dependency's method through an interface the
// method implements: io.Copy reads its source through io.Reader's Read,
// encoding/json decodes through json.Unmarshaler's UnmarshalJSON. No call in
// any graph names the method, so its callees read unreachable although they
// run (oracle: go-proxyproto GHSA-xcf7-q56x-78gh, `io.Copy(dst, conn)` into
// Conn.Read and readHeader; go-jose GO-2020-0010, ParseSigned's
// json.Unmarshal into JsonWebKey.UnmarshalJSON and ecPublicKey).
func TestGoSourceStandardLibraryCallsBack(t *testing.T) {
	t.Run("io.Copy from the application into Conn.Read", func(t *testing.T) {
		app := `package main

import (
	"io"
	"net"

	"example.com/lib"
)

func main() {
	var c net.Conn
	wrapped := lib.NewConn(c)
	io.Copy(io.Discard, wrapped)
}
`
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"conn.go": goConnPkg}, map[string]string{"main.go": app}, goLibModule+".(*Conn).readHeader"))
	})

	t.Run("json.Unmarshal in the dependency into UnmarshalJSON", func(t *testing.T) {
		app := `package main

import "example.com/lib"

func main() {
	_, _ = lib.Parse([]byte("{}"))
}
`
		reachedOrUndecided(t, goSourceVerdict(t, map[string]string{"key.go": goKeyPkg}, map[string]string{"main.go": app}, goLibModule+".(raw).ecPublicKey"))
	})

	// The same callback through an interface the dependency declares itself:
	// go-jose ships a fork of encoding/json (github.com/square/go-jose/json)
	// whose decoder calls `u.UnmarshalJSON` on its own Unmarshaler interface.
	// The call lands on the interface's method, which has no body; the method
	// that runs is any type's UnmarshalJSON.
	t.Run("interface the dependency declares", func(t *testing.T) {
		lib := map[string]string{
			"decode/decode.go": `package decode

type Unmarshaler interface {
	UnmarshalJSON([]byte) error
}

type decodeState struct{ data []byte }

func Unmarshal(data []byte, v any) error {
	d := &decodeState{data: data}
	return d.value(v)
}

func (d *decodeState) value(v any) error {
	u, _ := d.indirect(v)
	if u != nil {
		return u.UnmarshalJSON(d.data)
	}
	return nil
}

// indirect finds the Unmarshaler, as encoding/json's indirect does.
func (d *decodeState) indirect(v any) (Unmarshaler, bool) {
	u, ok := v.(Unmarshaler)
	return u, ok
}
`,
			"key.go": `package lib

import "example.com/lib/decode"

type Key struct{ X []byte }

func (k *Key) UnmarshalJSON(data []byte) error { return ecPublicKey(k, data) }

func ecPublicKey(k *Key, data []byte) error {
	k.X = data
	return nil
}

func Parse(data []byte) (*Key, error) {
	k := new(Key)
	err := decode.Unmarshal(data, k)
	return k, err
}
`,
		}
		app := `package main

import "example.com/lib"

func main() {
	_, _ = lib.Parse([]byte("{}"))
}
`
		reachedOrUndecided(t, goSourceVerdict(t, lib, map[string]string{"main.go": app}, goLibModule+".ecPublicKey"))
	})

	// The dependency is used, but no code that runs calls a standard library
	// package that calls back (strings does not): the callback methods do not
	// run, the target stays unreachable. Which values a call into io, fmt or
	// encoding/json is given is not tracked, so any such call would make the
	// methods candidates (unknown).
	t.Run("no call into a package that calls back", func(t *testing.T) {
		app := `package main

import (
	"net"
	"strings"

	"example.com/lib"
)

func main() {
	var c net.Conn
	_ = lib.NewConn(c)
	_ = strings.ToUpper("x")
}
`
		v := goSourceVerdict(t, map[string]string{"conn.go": goConnPkg}, map[string]string{"main.go": app}, goLibModule+".(*Conn).readHeader")
		if v.Verdict != Unreachable {
			t.Fatalf("verdict %s (%s), want unreachable: nothing reads the connection", v.Verdict, v.Reason)
		}
	})
}
