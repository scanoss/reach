// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/cpreproc"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The native link end-to-end tests build a C application and the C
// component copies it vendors from source, the way the client's reach
// command builds them (each copy its own graph, the application without
// them), and read the verdict of the lz4 card (CVE-2021-3520, sink
// LZ4_decompress_generic in lib/lz4.c). A C graph keys a call it could not
// resolve in the caller's directory by the caller's directory
// (myapp/src.LZ4_decompress_safe), so only the stitch's link by symbol name
// joins the application to the library.

const nativeAppModule = "myapp"

// buildNativeExport builds the graph of files written under a fresh
// directory with the C or C++ parser.
func buildNativeExport(t *testing.T, ecosystem, module string, files map[string]string) (gf.GraphFragmentExport, string) {
	t.Helper()
	dir := t.TempDir()
	writeGoTree(t, dir, files)
	parser := callgraph.NewParserForEcosystem(ecosystem)
	builder := callgraph.NewBuilderForEcosystem(ecosystem, parser)
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: ecosystem, RootModule: module, ProjectRoot: dir}), dir
}

func lz4Card(t *testing.T) *Card {
	t.Helper()
	set, err := LoadDir("testdata/native-cards")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range set.Cards {
		if c.Advisory == "CVE-2021-3520" {
			return c
		}
	}
	t.Fatal("no CVE-2021-3520 card")
	return nil
}

// nativeVerdicts analyzes app against components (each built as its own C
// graph from its files), with the macros of the application's sources.
func nativeVerdicts(t *testing.T, app map[string]string, components map[ComponentKey]map[string]string, cards ...*Card) *Report {
	t.Helper()
	appExport, appDir := buildNativeExport(t, "c", nativeAppModule, app)
	macros, err := cpreproc.FunctionMacrosInDir(appDir)
	if err != nil {
		t.Fatal(err)
	}
	in := Input{
		CallSites:    &appExport,
		Fragments:    map[ComponentKey]Fragment{},
		Cards:        &CardSet{Cards: cards},
		NativeMacros: macros,
	}
	for key, files := range components {
		export, _ := buildNativeExport(t, "c", filepath.Base(key.Purl), files)
		in.Fragments[key] = export.ToFragment(key)
		in.Dependencies = append(in.Dependencies, appreach.Dependency{Purl: key.Purl, Version: key.Version, Direct: true})
	}
	return mustAnalyze(t, in)
}

func verdictOf(t *testing.T, r *Report, advisory string) AdvisoryVerdict {
	t.Helper()
	for _, v := range r.Verdicts {
		if v.Advisory == advisory {
			return v
		}
	}
	t.Fatalf("no verdict for %s in %+v", advisory, r.Verdicts)
	return AdvisoryVerdict{}
}

// main calls unpack in another directory, which calls the library's public
// decoder: both calls are keyed in the caller's directory and link by name.
func TestNativeLinkReachesTheLibrarySink(t *testing.T) {
	app := map[string]string{
		"src/main.c": `int unpack(const char* s, char* d);
int main(void) { char d[4]; return unpack("x", d); }
`,
		"src/codec/unpack.c": `#include "lz4.h"
int unpack(const char* s, char* d) { return LZ4_decompress_safe(s, d, 1, 4); }
`,
	}
	v := verdictOf(t, nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
	chainTo(t, v, "myapp/src.main", "myapp/src/codec.unpack", "lz4/lib.LZ4_decompress_safe", "lz4/lib/lz4.c.LZ4_decompress_generic")
}

// An application that only sizes its buffers with LZ4_compressBound links
// the library but never decodes: the sink is unreachable.
func TestNativeLinkCompressOnlyIsUnreachable(t *testing.T) {
	app := map[string]string{
		"src/main.c": `#include "lz4.h"
int main(void) { return LZ4_compressBound(64); }
`,
	}
	v := verdictOf(t, nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Unreachable {
		t.Fatalf("verdict %s (%s), want unreachable; %+v", v.Verdict, v.Reason, v)
	}
}

// A call written through a function-like macro of the application's headers
// is a call to the macro's name; one level of expansion links its body.
func TestNativeLinkThroughAMacro(t *testing.T) {
	app := map[string]string{
		"include/dec.h": `#define DEC(a,b) LZ4_decompress_safe(a, b, 1, \
	4)
`,
		"src/main.c": `#include "dec.h"
int main(void) { char d[4]; return DEC("x", d); }
`,
	}
	v := verdictOf(t, nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
	chainTo(t, v, "myapp/src.main", "lz4/lib.LZ4_decompress_safe", "lz4/lib/lz4.c.LZ4_decompress_generic")
}

// A call written through an object-like macro that aliases a library
// function (libavc's svc fuzzer: `#define ivd_api_function
// isvcd_api_function`) calls that function, from C and from C++.
func TestNativeLinkThroughAnAliasMacro(t *testing.T) {
	src := `#include "lz4.h"
#define decode LZ4_decompress_safe
int main(void) { char d[4]; return decode("x", d, 1, 4); }
`
	t.Run("c", func(t *testing.T) {
		v := verdictOf(t, nativeVerdicts(t, map[string]string{"src/main.c": src}, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
		if v.Verdict != Reachable {
			t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
		}
		chainTo(t, v, "myapp/src.main", "lz4/lib.LZ4_decompress_safe", "lz4/lib/lz4.c.LZ4_decompress_generic")
	})
	t.Run("cpp", func(t *testing.T) {
		appExport, appDir := buildNativeExport(t, "cpp", nativeAppModule, map[string]string{"src/main.cpp": src})
		macros, err := cpreproc.FunctionMacrosInDir(appDir)
		if err != nil {
			t.Fatal(err)
		}
		lib, _ := buildNativeExport(t, "c", "lz4", lz4Lib)
		v := only(t, mustAnalyze(t, Input{
			Dependencies: []appreach.Dependency{{Purl: lz4Key.Purl, Version: lz4Key.Version, Direct: true}},
			Fragments:    map[ComponentKey]Fragment{lz4Key: lib.ToFragment(lz4Key)},
			CallSites:    &appExport,
			Cards:        &CardSet{Cards: []*Card{lz4Card(t)}},
			NativeMacros: macros,
		}))
		if v.Verdict != Reachable {
			t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
		}
	})
}

// A C card's conditions name a library function by its link name, the way
// its targets do: the arg_value and call_present conditions read the call
// the application makes (LZ4_decompress_safe(s, d, 1, 4)) instead of finding
// no function of that name.
func TestNativeConditionsResolveByLinkName(t *testing.T) {
	app := map[string]string{
		"src/main.c": `#include "lz4.h"
int main(void) { char d[4]; return LZ4_decompress_safe("x", d, 1, 4); }
`,
	}
	idx := 3
	withConditions := func(id string, cond *Condition) *Card {
		c := *lz4Card(t)
		c.Advisory, c.RuleID, c.Conditions = id, RuleIDPrefix+id, cond
		return &c
	}
	r := nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib},
		withConditions("CVE-TEST-ARG-MET", &Condition{ArgValue: &ArgValue{Target: "LZ4_decompress_safe", Index: &idx, Keyword: "maxDecompressedSize", In: []string{"4"}}}),
		withConditions("CVE-TEST-ARG-NOT-MET", &Condition{ArgValue: &ArgValue{Target: "LZ4_decompress_safe", Index: &idx, Keyword: "maxDecompressedSize", In: []string{"65536"}}}),
		withConditions("CVE-TEST-CALL", &Condition{CallPresent: "LZ4_decompress_safe"}))
	for id, want := range map[string]Verdict{"CVE-TEST-ARG-MET": Reachable, "CVE-TEST-ARG-NOT-MET": Conditional, "CVE-TEST-CALL": Reachable} {
		if v := verdictOf(t, r, id); v.Verdict != want {
			t.Errorf("%s: verdict %s (%s), want %s; conditions %+v", id, v.Verdict, v.Reason, want, v.Conditions)
		}
	}
	// The argument resolves by link name and is decided, not left undetermined.
	if v := verdictOf(t, r, "CVE-TEST-ARG-NOT-MET"); v.ConditionsOutcome != NotMet || v.Reason != ReasonConditionsNotMet {
		t.Errorf("CVE-TEST-ARG-NOT-MET: outcome %s reason %s, want not_met / %s", v.ConditionsOutcome, v.Reason, ReasonConditionsNotMet)
	}
}

// Two component copies define inflate: a linker would pick one by link
// order, which the source cannot tell, so a finding the application reaches
// only through that call is unknown (ambiguous_symbol). A symbol only one
// copy defines still links exactly.
func TestNativeLinkAmbiguousSymbol(t *testing.T) {
	zlib := ComponentKey{Purl: "pkg:github/madler/zlib", Version: "1.2.11"}
	bundled := ComponentKey{Purl: "pkg:github/acme/minizip", Version: "1.0.0"}
	zlibFiles := map[string]string{
		"inflate.c": `static int inflate_fast(int n) { return n; }
int inflate(int n) { return inflate_fast(n); }
int zlibVersion(void) { return 1; }
`,
	}
	bundledFiles := map[string]string{
		"zlib/inflate.c": `int inflate(int n) { return n + 1; }
`,
	}
	card := func(id, function string) *Card {
		return &Card{
			RuleID: RuleIDPrefix + id, Advisory: id, PURL: zlib.Purl,
			Affected: affected.Affected{Versions: []string{zlib.Version}},
			Targets:  []Target{{Function: function, File: "inflate.c", Role: RoleRootCause}},
		}
	}
	app := map[string]string{
		"src/main.c": `int inflate(int n);
int zlibVersion(void);
int main(void) { return inflate(1) + zlibVersion(); }
`,
	}
	r := nativeVerdicts(t, app, map[ComponentKey]map[string]string{zlib: zlibFiles, bundled: bundledFiles},
		card("CVE-TEST-INFLATE", "inflate_fast"), card("CVE-TEST-VERSION", "zlibVersion"))
	v := verdictOf(t, r, "CVE-TEST-INFLATE")
	if v.Verdict != Unknown || v.Reason != appreach.ReasonAmbiguousSymbol {
		t.Fatalf("inflate verdict %s (%s), want unknown (ambiguous_symbol); %+v", v.Verdict, v.Reason, v)
	}
	if v := verdictOf(t, r, "CVE-TEST-VERSION"); v.Verdict != Reachable {
		t.Fatalf("zlibVersion verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
}

// A C++ application calls a component's namespace function and method: the
// graph keys them in the application's module (app.(zz).free_decode) and the
// qualified name links them to the component's.
func TestNativeLinkCpp(t *testing.T) {
	lib := ComponentKey{Purl: "pkg:github/acme/zz", Version: "2.0.0"}
	libExport, _ := buildNativeExport(t, "cpp", "zz", map[string]string{
		"src/dec.cpp": `namespace zz {
static int checked(int a) { return a; }
int free_decode(int a, int b) { return checked(a) + b; }
}
`,
	})
	appExport, _ := buildNativeExport(t, "cpp", "app", map[string]string{
		"main.cpp": `namespace zz { int free_decode(int a, int b); }
int run() { return zz::free_decode(1, 2); }
`,
	})
	card := &Card{
		RuleID: RuleIDPrefix + "CVE-TEST-ZZ", Advisory: "CVE-TEST-ZZ", PURL: lib.Purl,
		Affected: affected.Affected{Versions: []string{lib.Version}},
		Targets:  []Target{{Function: "zz::free_decode", File: "src/dec.cpp", Role: RoleRootCause}},
	}
	v := only(t, mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{{Purl: lib.Purl, Version: lib.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{lib: libExport.ToFragment(lib)},
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: []*Card{card}},
	}))
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
}
