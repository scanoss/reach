// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The C++ link end-to-end tests build a C++ application and the zz component
// it vendors from source, each its own graph as the client builds them, and
// read the verdicts of cards on zz's functions: what the stitch joins by more
// than a symbol's name (stitch_native_cpp.go).

var zzKey = ComponentKey{Purl: "pkg:github/acme/zz", Version: "1.0.0"}

var zzLib = map[string]string{
	"include/zz/codec.h": `#pragma once
namespace zz {
int parse(const char* s);
int with_buffer(int n);
class Buffer { public: explicit Buffer(int n); ~Buffer(); private: int n_; };
class Codec { public: int decode(int a); int decode(int a, int b); };
class Stream { public: virtual ~Stream(); virtual int read(int n) = 0; };
class FileStream : public Stream { public: int read(int n) override; };
class Unrelated { public: virtual int read(int n); };
inline namespace v2 { int fast(int a); }
}
`,
	"src/codec.cpp": `#include "zz/codec.h"
namespace zz {
static int parse_header(const char* s) { return s[0]; }
int parse(const char* s) { return parse_header(s); }
static void release(int n) { (void)n; }
Buffer::Buffer(int n) : n_(n) {}
Buffer::~Buffer() { release(n_); }
int with_buffer(int n) { Buffer b(n); return n; }
int Codec::decode(int a) { return a; }
int Codec::decode(int a, int b) { return a + b; }
Stream::~Stream() {}
int FileStream::read(int n) { return n; }
int Unrelated::read(int n) { return n; }
namespace v2 { int fast(int a) { return a; } }
}
`,
}

func zzCard(id, function string) *Card {
	return &Card{
		RuleID: RuleIDPrefix + id, Advisory: id, PURL: zzKey.Purl,
		Affected: affected.Affected{Versions: []string{zzKey.Version}},
		Targets:  []Target{{Function: function, File: "src/codec.cpp", Role: RoleRootCause}},
	}
}

// cppVerdicts analyzes a C++ application against zz, each built from source.
func cppVerdicts(t *testing.T, app map[string]string, cards ...*Card) *Report {
	t.Helper()
	appExport, _ := buildNativeExport(t, "cpp", nativeAppModule, app)
	libExport, _ := buildNativeExport(t, "cpp", "zz", zzLib)
	return mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{{Purl: zzKey.Purl, Version: zzKey.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{zzKey: libExport.ToFragment(zzKey)},
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: cards},
	})
}

func wantVerdict(t *testing.T, r *Report, advisory string, want Verdict) AdvisoryVerdict {
	t.Helper()
	v := verdictOf(t, r, advisory)
	if v.Verdict != want {
		t.Fatalf("%s verdict %s (%s), want %s; %+v", advisory, v.Verdict, v.Reason, want, v)
	}
	return v
}

// A namespace function called through a using declaration, and one defined
// in an inline namespace called by its namespace's name.
func TestCPPLinkNamespaceFunctions(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
using zz::parse;
int header() { return parse("x"); }
int main() { return header() + zz::fast(1); }
`,
	}
	r := cppVerdicts(t, app, zzCard("CVE-TEST-PARSE", "zz::parse_header"), zzCard("CVE-TEST-FAST", "zz::v2::fast"))
	v := wantVerdict(t, r, "CVE-TEST-PARSE", Reachable)
	chainTo(t, v, "myapp/src.header", "zz/src.(zz).parse", "zz/src/codec.cpp.(zz).parse_header")
	v = wantVerdict(t, r, "CVE-TEST-FAST", Reachable)
	chainTo(t, v, "myapp/src.main", "zz/src.(zz::v2).fast")
}

// A using directive brings the namespace's functions in unqualified.
func TestCPPLinkUsingDirective(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
using namespace zz;
int main() { return parse("x"); }
`,
	}
	v := wantVerdict(t, cppVerdicts(t, app, zzCard("CVE-TEST-PARSE", "zz::parse_header")), "CVE-TEST-PARSE", Reachable)
	chainTo(t, v, "myapp/src.main", "zz/src.(zz).parse", "zz/src/codec.cpp.(zz).parse_header")
}

// A member call joins the overload its argument count selects, and only
// that one: decode(int) does not reach decode(int, int).
func TestCPPLinkOverloadByArity(t *testing.T) {
	one := zzCard("CVE-TEST-DECODE1", "zz::Codec::decode#1")
	two := zzCard("CVE-TEST-DECODE2", "zz::Codec::decode#2")
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
int main() { zz::Codec c; return c.decode(1); }
`,
	}
	r := cppVerdicts(t, app, one, two)
	v := wantVerdict(t, r, "CVE-TEST-DECODE1", Reachable)
	chainTo(t, v, "myapp/src.main", "zz/src.(zz::Codec).decode")
	wantVerdict(t, r, "CVE-TEST-DECODE2", Unreachable)

	app["src/main.cpp"] = `#include "zz/codec.h"
int main() { zz::Codec c; return c.decode(1, 2); }
`
	r = cppVerdicts(t, app, one, two)
	v = wantVerdict(t, r, "CVE-TEST-DECODE2", Reachable)
	chainTo(t, v, "myapp/src.main", "zz/src/codec.cpp.(zz::Codec).decode")
	wantVerdict(t, r, "CVE-TEST-DECODE1", Unreachable)
}

// Constructing a zz::Buffer runs its destructor when the object goes out of
// scope: the sink in ~Buffer is reachable from the function that builds it.
func TestCPPLinkRAIIDestructor(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
void fill() { zz::Buffer b(4); }
int main() { fill(); return 0; }
`,
	}
	r := cppVerdicts(t, app, zzCard("CVE-TEST-DTOR", "zz::Buffer::~Buffer"), zzCard("CVE-TEST-RELEASE", "zz::release"))
	v := wantVerdict(t, r, "CVE-TEST-DTOR", Reachable)
	chainTo(t, v, "myapp/src.fill", "zz/src.(zz::Buffer).~Buffer")
	v = wantVerdict(t, r, "CVE-TEST-RELEASE", Reachable)
	chainTo(t, v, "myapp/src.fill", "zz/src.(zz::Buffer).~Buffer", "zz/src/codec.cpp.(zz).release")

	// A construction inside the component reaches the destructor too.
	app["src/main.cpp"] = `#include "zz/codec.h"
int main() { return zz::with_buffer(2); }
`
	v = wantVerdict(t, cppVerdicts(t, app, zzCard("CVE-TEST-DTOR", "zz::Buffer::~Buffer")), "CVE-TEST-DTOR", Reachable)
	chainTo(t, v, "myapp/src.main", "zz/src.(zz).with_buffer", "zz/src.(zz::Buffer).~Buffer")
}

// A call through a zz::Stream reference reaches the override in every class
// derived from Stream, FileStream's, and not the read of an unrelated class.
func TestCPPLinkVirtualThroughBase(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
int consume(zz::Stream& s) { return s.read(4); }
int main() { zz::FileStream fs; return consume(fs); }
`,
	}
	r := cppVerdicts(t, app, zzCard("CVE-TEST-READ", "zz::FileStream::read"), zzCard("CVE-TEST-UNRELATED", "zz::Unrelated::read"))
	v := wantVerdict(t, r, "CVE-TEST-READ", Reachable)
	chainTo(t, v, "myapp/src.consume", "zz/src.(zz::FileStream).read")
	wantVerdict(t, r, "CVE-TEST-UNRELATED", Unreachable)
}

// A call through a std::unique_ptr's -> is a call on the class it points to.
func TestCPPLinkVirtualThroughSmartPointer(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
#include <memory>
int main() { std::unique_ptr<zz::Stream> p(new zz::FileStream()); return p->read(1); }
`,
	}
	v := wantVerdict(t, cppVerdicts(t, app, zzCard("CVE-TEST-READ", "zz::FileStream::read")), "CVE-TEST-READ", Reachable)
	chainTo(t, v, "myapp/src.main", "zz/src.(zz::FileStream).read")
}
