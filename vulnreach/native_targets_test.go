// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"slices"
	"sort"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The native target tests build C and C++ fragments from invented sources
// shaped like a vendored compression library and resolve card targets named
// by link name and upstream file.

var lz4Key = ComponentKey{Purl: "pkg:github/lz4/lz4", Version: "1.9.3"}

// lz4Lib is the library as its repository lays it out. read_byte is a
// static of the same name in two files, so the graph keys each by its file.
var lz4Lib = map[string]string{
	"lib/lz4.h": `int LZ4_decompress_safe(const char* src, char* dst, int srcSize, int dstCapacity);
int LZ4_compressBound(int inputSize);
`,
	"lib/lz4.c": `#include "lz4.h"
static int read_byte(const char* p) { return p[0]; }
static int LZ4_decompress_generic(const char* src, char* dst, int srcSize, int dstCapacity) {
	return read_byte(src) + srcSize + dstCapacity;
}
int LZ4_decompress_safe(const char* src, char* dst, int srcSize, int dstCapacity) {
	return LZ4_decompress_generic(src, dst, srcSize, dstCapacity);
}
int LZ4_compressBound(int inputSize) { return inputSize + 16; }
`,
	"lib/lz4hc.c": `static int read_byte(const char* p) { return p[1]; }
int LZ4_compress_HC(const char* src, char* dst, int n) { return read_byte(src) + n; }
`,
	"programs/lz4cli.c": `int LZ4_cli_main(int argc) { return argc; }
`,
}

func buildNativeFragment(t *testing.T, ecosystem, dir, module string, files map[string]string) Fragment {
	t.Helper()
	writeGoTree(t, dir, files)
	parser := callgraph.NewParserForEcosystem(ecosystem)
	builder := callgraph.NewBuilderForEcosystem(ecosystem, parser)
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	export := fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: ecosystem, RootModule: module, ProjectRoot: dir})
	return export.ToFragment(lz4Key)
}

func under(prefix string, files map[string]string) map[string]string {
	out := make(map[string]string, len(files))
	for name, body := range files {
		out[filepath.Join(prefix, name)] = body
	}
	return out
}

func nativeCard(targets ...Target) *Card {
	return &Card{
		RuleID: "vuln.CVE-2021-3520", Advisory: "CVE-2021-3520", PURL: lz4Key.Purl,
		Affected: affected.Affected{Versions: []string{lz4Key.Version}},
		Targets:  targets,
	}
}

// resolvedKeys annotates frag with one target and returns the keys it
// resolved to, sorted, and whether any match was lenient.
func resolvedKeys(frag Fragment, target Target, paths map[string]string) ([]string, bool) {
	got := AnnotatePaths(frag, []*Card{nativeCard(target)}, paths)
	var keys []string
	lenient := false
	for _, r := range got.Resolved {
		keys = append(keys, r.Function)
		lenient = lenient || r.Lenient
	}
	sort.Strings(keys)
	return keys, lenient
}

// {LZ4_decompress_generic, lib/lz4.c} resolves wherever the copy sits: the
// repository itself (root lz4), a vendored copy under the application's tree
// (root myapp, keys myapp/third_party/lz4/lib/...), and a graph built from
// lib/ alone (file paths lz4.c). The sink is static, so each graph keys it by
// its file; the public trigger is keyed by directory.
func TestResolveNativeTargetAcrossRoots(t *testing.T) {
	sink := Target{Function: "LZ4_decompress_generic", File: "lib/lz4.c", Role: RoleRootCause}
	for _, tc := range []struct {
		name, module, subdir string
		files                map[string]string
		want                 string
	}{
		{"repository", "lz4", "", lz4Lib, "lz4/lib/lz4.c.LZ4_decompress_generic"},
		{"vendored", "myapp", "", under("third_party/lz4", lz4Lib), "myapp/third_party/lz4/lib/lz4.c.LZ4_decompress_generic"},
		{"lib directory", "lz4", "lib", lz4Lib, "lz4/lz4.c.LZ4_decompress_generic"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			root := t.TempDir()
			writeGoTree(t, root, tc.files)
			frag := buildNativeFragment(t, "c", filepath.Join(root, tc.subdir), tc.module, nil)
			keys, lenient := resolvedKeys(frag, sink, nil)
			if len(keys) != 1 || keys[0] != tc.want || lenient {
				t.Fatalf("resolved %v (lenient %v), want [%s]; functions: %v", keys, lenient, tc.want, functionKeys(frag))
			}
			// The trigger resolves the same way; the name in another file is
			// the one function of that name, which the card means.
			if keys, _ := resolvedKeys(frag, Target{Function: "LZ4_decompress_safe", File: "lib/lz4.c", Role: RoleTrigger}, nil); len(keys) != 1 {
				t.Errorf("trigger resolved %v", keys)
			}
			if keys, lenient := resolvedKeys(frag, Target{Function: "LZ4_decompress_generic", File: "lib/lz4hc.c", Role: RoleRootCause}, nil); len(keys) != 1 || lenient {
				t.Errorf("a target in another file resolved %v (lenient %v), want the one definition", keys, lenient)
			}
		})
	}
}

// A file-scoped static resolves only through its own file: read_byte is
// defined in lz4.c and in lz4hc.c, and each file names one of them.
func TestResolveNativeStaticOnlyThroughItsFile(t *testing.T) {
	frag := buildNativeFragment(t, "c", t.TempDir(), "lz4", lz4Lib)
	inLZ4, _ := resolvedKeys(frag, Target{Function: "read_byte", File: "lib/lz4.c", Role: RoleRootCause}, nil)
	inHC, _ := resolvedKeys(frag, Target{Function: "read_byte", File: "lib/lz4hc.c", Role: RoleRootCause}, nil)
	if len(inLZ4) != 1 || len(inHC) != 1 || inLZ4[0] == inHC[0] {
		t.Fatalf("lz4.c: %v, lz4hc.c: %v; functions: %v", inLZ4, inHC, functionKeys(frag))
	}
	if fn := functionByKey(frag, inLZ4[0]); fn.FilePath != "lib/lz4.c" {
		t.Errorf("lz4.c target resolved into %s", fn.FilePath)
	}
	if keys, _ := resolvedKeys(frag, Target{Function: "read_byte", File: "lib/lz4frame.c", Role: RoleRootCause}, nil); len(keys) != 0 {
		t.Errorf("a file that does not define it resolved %v", keys)
	}
	// A path is matched at directory boundaries, not as a string suffix.
	if keys, _ := resolvedKeys(frag, Target{Function: "read_byte", File: "hc.c", Role: RoleRootCause}, nil); len(keys) != 0 {
		t.Errorf("hc.c resolved %v", keys)
	}
}

// An exact path map decides the files it maps: a graph built from lib/ has
// lz4.c, which the suffix rule would match to any upstream */lz4.c. A map that
// puts the file elsewhere still finds the copy's one definition of the name.
func TestResolveNativeWithPathMap(t *testing.T) {
	root := t.TempDir()
	writeGoTree(t, root, lz4Lib)
	frag := buildNativeFragment(t, "c", filepath.Join(root, "lib"), "lz4", nil)
	sink := Target{Function: "LZ4_decompress_generic", File: "lib/lz4.c", Role: RoleRootCause}
	if keys, lenient := resolvedKeys(frag, sink, map[string]string{"lz4.c": "lib/lz4.c"}); len(keys) != 1 || lenient {
		t.Errorf("mapped to lib/lz4.c: resolved %v (lenient %v)", keys, lenient)
	}
	if keys, lenient := resolvedKeys(frag, sink, map[string]string{"lz4.c": "programs/lz4.c"}); len(keys) != 1 || lenient {
		t.Errorf("mapped to programs/lz4.c: resolved %v (lenient %v), want the one definition", keys, lenient)
	}
}

const codecCPP = `namespace zz {
class Decoder {
public:
	int decode(const char* p);
	int decode(const char* p, int n);
};
int Decoder::decode(const char* p) { return p[0]; }
int Decoder::decode(const char* p, int n) { return p[n]; }
int free_decode(const char* p) { Decoder d; return d.decode(p); }
}
`

// A C++ target names the qualified name, with an optional arity that picks
// one overload; without it every overload in the file resolves, leniently.
func TestResolveNativeCPP(t *testing.T) {
	frag := buildNativeFragment(t, "cpp", t.TempDir(), "codec", map[string]string{"src/codec.cpp": codecCPP})
	for _, tc := range []struct {
		function    string
		want        int
		wantLenient bool
	}{
		{"(zz::Decoder).decode", 2, true},
		{"zz::Decoder::decode", 2, true},
		{"(zz::Decoder).decode#2", 1, false},
		{"zz::Decoder::decode#1", 1, false},
		{"(zz::Decoder).decode#3", 0, false},
		{"(zz).free_decode", 1, false},
		{"zz::free_decode", 1, false},
		{"free_decode", 1, true}, // the card omits the namespace
	} {
		keys, lenient := resolvedKeys(frag, Target{Function: tc.function, File: "src/codec.cpp", Role: RoleRootCause}, nil)
		if len(keys) != tc.want || lenient != tc.wantLenient {
			t.Errorf("%s: resolved %v (lenient %v), want %d (lenient %v); functions: %v", tc.function, keys, lenient, tc.want, tc.wantLenient, functionKeys(frag))
		}
	}
}

func TestNativeName(t *testing.T) {
	for _, tc := range []struct {
		key, name string
		arity     int
	}{
		{"lz4/lib.LZ4_decompress_generic", "LZ4_decompress_generic", -1},
		{"myapp/third_party/lz4/lib/lz4.c.read_byte", "read_byte", -1},
		{"LZ4_decompress_generic", "LZ4_decompress_generic", -1},
		{"lib.(zz::Decoder).decode#2", "zz::Decoder::decode", 2},
		{"lib/codec.cpp.(zz).helper", "zz::helper", -1},
		{"(zz::Decoder).decode", "zz::Decoder::decode", -1},
		{"::zz::Decoder::decode", "zz::Decoder::decode", -1},
		{"yaml.(load", "", -1},
	} {
		name, arity := gf.NativeLinkName(tc.key)
		if name != tc.name || arity != tc.arity {
			t.Errorf("NativeLinkName(%q) = %q, %d; want %q, %d", tc.key, name, arity, tc.name, tc.arity)
		}
	}
}

func functionKeys(frag Fragment) []string {
	var out []string
	for _, fn := range frag.Functions {
		out = append(out, fn.Signature+" ("+fn.FilePath+")")
	}
	slices.Sort(out)
	return out
}

func functionByKey(frag Fragment, key string) Function {
	for _, fn := range frag.Functions {
		if fn.Signature == key {
			return fn
		}
	}
	return Function{}
}

// Analyze resolves native targets with the caller's exact path map
// (Input.UpstreamPaths). The application calls the trigger by its graph key,
// the join a native link pass will make.
func TestAnalyzeNativeTargetsWithUpstreamPaths(t *testing.T) {
	root := t.TempDir()
	writeGoTree(t, root, lz4Lib)
	frag := buildNativeFragment(t, "c", filepath.Join(root, "lib"), "lz4", nil)
	card := nativeCard(
		Target{Function: "LZ4_decompress_generic", File: "lib/lz4.c", Role: RoleRootCause},
		Target{Function: "LZ4_decompress_safe", File: "lib/lz4.c", Role: RoleTrigger},
	)
	analyze := func(paths map[string]string) AdvisoryVerdict {
		in := Input{
			Dependencies: []appreach.Dependency{{Purl: lz4Key.Purl, Version: lz4Key.Version, Direct: true}},
			Fragments:    map[ComponentKey]Fragment{lz4Key: frag},
			CallSites:    appSites(appCall{caller: "myapp/src.main", target: "lz4.LZ4_decompress_safe", line: 3}),
			Cards:        &CardSet{Cards: []*Card{card}},
		}
		if paths != nil {
			in.UpstreamPaths = map[ComponentKey]map[string]string{lz4Key: paths}
		}
		return only(t, mustAnalyze(t, in))
	}
	if v := analyze(nil); v.Verdict != Reachable {
		t.Errorf("suffix match: verdict = %+v", v)
	}
	if v := analyze(map[string]string{"lz4.c": "lib/lz4.c"}); v.Verdict != Reachable {
		t.Errorf("mapped to lib/lz4.c: verdict = %+v", v)
	}
	// Mapped elsewhere, the file is still the one place those names are
	// defined: the targets resolve.
	if v := analyze(map[string]string{"lz4.c": "programs/lz4.c"}); v.Verdict != Reachable {
		t.Errorf("mapped elsewhere: verdict = %+v", v)
	}
}

// A card's file is a hint. The function a card names may sit in another file
// of the copy: sqlite vendored as the sqlite3.c amalgamation, where the card
// says src/main.c, or a function libpcap moved between releases. When no
// function of that name is in the target's file, the one function of that
// name in the copy resolves; a name defined in two files (a static of each)
// stays unresolved, as nothing says which one is meant.
func TestResolveNativeFileIsAHint(t *testing.T) {
	frag := buildNativeFragment(t, "c", t.TempDir(), "sqlite", map[string]string{"sqlite3.c": `static int lookupName(const char* z) { return z[0]; }
int sqlite3_exec(const char* sql) { return lookupName(sql); }
`})
	for _, tc := range []struct{ function, file string }{
		{"sqlite3_exec", "src/main.c"},
		{"lookupName", "src/resolve.c"},
	} {
		keys, lenient := resolvedKeys(frag, Target{Function: tc.function, File: tc.file, Role: RoleRootCause}, nil)
		if len(keys) != 1 || lenient {
			t.Errorf("%s in %s: resolved %v (lenient %v), want the one definition; functions: %v", tc.function, tc.file, keys, lenient, functionKeys(frag))
		}
	}
	lz4 := buildNativeFragment(t, "c", t.TempDir(), "lz4", lz4Lib)
	if keys, _ := resolvedKeys(lz4, Target{Function: "read_byte", File: "lib/lz4frame.c", Role: RoleRootCause}, nil); len(keys) != 0 {
		t.Errorf("read_byte, a static of two files, resolved %v", keys)
	}
}

// A C++ name a card qualifies differently from the graph resolves, leniently,
// to the one function whose qualifiers contain the card's, or are contained
// in them: the card omits a namespace (httplib::stream_line_reader for
// httplib::detail::stream_line_reader), or the graph lost one (an out-of-class
// inline definition keyed by its class alone).
func TestResolveNativeCPPQualifiers(t *testing.T) {
	frag := buildNativeFragment(t, "cpp", t.TempDir(), "hl", map[string]string{"hl.h": `namespace hl {
namespace detail {
class stream_line_reader { public: bool getline() { return true; } };
}
class Server { public: bool listen(int port); };
inline bool Server::listen(int port) { return port > 0; }
}
class Server2 { public: bool getline() { return false; } };
`})
	for _, tc := range []struct {
		function    string
		want        int
		wantLenient bool
	}{
		{"(hl::stream_line_reader).getline", 1, true},
		{"(detail).stream_line_reader::getline", 1, true},
		{"Server::listen", 1, true},
		{"hl::Server::listen", 1, false},
		{"other::stream_line_reader::getline", 0, false},
		{"getline", 0, false}, // two classes define one
	} {
		keys, lenient := resolvedKeys(frag, Target{Function: tc.function, File: "hl.h", Role: RoleRootCause}, nil)
		if len(keys) != tc.want || lenient != tc.wantLenient {
			t.Errorf("%s: resolved %v (lenient %v), want %d lenient; functions: %v", tc.function, keys, lenient, tc.want, functionKeys(frag))
		}
	}
}
