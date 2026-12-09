// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import "testing"

// A receiver whose type is written in any way the compiler reads as
// zz::Stream reaches the override in every class derived from it.
func TestCPPLinkReceiverTypeSpellings(t *testing.T) {
	cases := map[string]string{
		"using-declaration": `#include "zz/codec.h"
using zz::Stream;
int consume(Stream* s) { return s->read(4); }
int main() { zz::FileStream fs; return consume(&fs); }
`,
		"using-directive": `#include "zz/codec.h"
using namespace zz;
int consume(Stream* s) { return s->read(4); }
int main() { FileStream fs; return consume(&fs); }
`,
		"using-alias": `#include "zz/codec.h"
using Src = zz::Stream;
int consume(Src* s) { return s->read(4); }
int main() { zz::FileStream fs; return consume(&fs); }
`,
		"typedef": `#include "zz/codec.h"
typedef zz::Stream Src;
int consume(Src* s) { return s->read(4); }
int main() { zz::FileStream fs; return consume(&fs); }
`,
		"reference": `#include "zz/codec.h"
using zz::Stream;
int consume(Stream& s) { return s.read(4); }
int main() { zz::FileStream fs; return consume(fs); }
`,
		"unique-ptr": `#include "zz/codec.h"
#include <memory>
using zz::Stream;
int consume(std::unique_ptr<Stream> s) { return s->read(4); }
int main() { return consume(std::unique_ptr<Stream>(new zz::FileStream())); }
`,
		"inside-namespace": `#include "zz/codec.h"
namespace zz {
int consume(Stream* s) { return s->read(4); }
}
int main() { zz::FileStream fs; return zz::consume(&fs); }
`,
		"nested-namespace": `#include "zz/codec.h"
namespace app {
using namespace zz;
int consume(Stream* s) { return s->read(4); }
}
int main() { zz::FileStream fs; return app::consume(&fs); }
`,
	}
	for name, src := range cases {
		t.Run(name, func(t *testing.T) {
			r := cppVerdicts(t, map[string]string{"src/main.cpp": src},
				zzCard("CVE-TEST-READ", "zz::FileStream::read"), zzCard("CVE-TEST-UNRELATED", "zz::Unrelated::read"))
			wantVerdict(t, r, "CVE-TEST-READ", Reachable)
			wantVerdict(t, r, "CVE-TEST-UNRELATED", Unreachable)
		})
	}
}

// A call on a receiver whose class the graph cannot name (a template
// parameter) may run any zz method of its name: unknown, never unreachable.
func TestCPPLinkUnresolvedReceiverIsUnknown(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
template <typename T> int consume(T* s) { return s->read(4); }
int main() { zz::FileStream fs; return consume(&fs); }
`,
	}
	r := cppVerdicts(t, app, zzCard("CVE-TEST-READ", "zz::FileStream::read"), zzCard("CVE-TEST-UNRELATED", "zz::Unrelated::read"))
	wantVerdict(t, r, "CVE-TEST-READ", Unknown)
	wantVerdict(t, r, "CVE-TEST-UNRELATED", Unknown)
}

// A call on a class std declares links no zz method of its name.
func TestCPPLinkStdReceiverLinksNothing(t *testing.T) {
	app := map[string]string{
		"src/main.cpp": `#include "zz/codec.h"
#include <fstream>
int main() { std::ifstream f("x"); char b[4]; f.read(b, 4); return 0; }
`,
	}
	wantVerdict(t, cppVerdicts(t, app, zzCard("CVE-TEST-READ", "zz::FileStream::read")), "CVE-TEST-READ", Unreachable)
}
