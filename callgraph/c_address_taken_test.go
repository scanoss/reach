// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// A C function named as a value that the graph does not declare (a
// dependency's, here lz4's) is an edge to the key a call of the name would
// have: from <varinit:file> for a file-scope table, from the function for a
// callback argument or an assignment. A macro, an enumerator, a variable and
// NULL are no function and add nothing.
func TestCAddressTakenExternalFunctions(t *testing.T) {
	t.Parallel()
	src := `#include "lz4.h"

#define BUF_SIZE 64
enum mode { MODE_FAST, MODE_SAFE };
typedef int (*decoder_fn)(const char *, char *, int, int);

static decoder_fn table[] = { LZ4_decompress_safe, &LZ4_decompress_fast };
static int counter;
int verbose = 0;

static int local_decode(const char *s, char *d, int n, int c) { return n; }

int run(const char *src, char *dst, int mode)
{
    decoder_fn f = mode == MODE_SAFE ? LZ4_decompress_safe_partial : local_decode;
    register_codec(LZ4_compress_default, NULL, BUF_SIZE, MODE_FAST, &counter, verbose, stdout);
    return f(src, dst, BUF_SIZE, BUF_SIZE);
}
`
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "main.c"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	graph, err := NewBuilderForEcosystem("c", NewParserForEcosystem("c")).
		BuildFromDirectories([]PackageDir{{Dir: dir, ImportPath: "myapp/src"}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	callers := func(key string) []string {
		out := append([]string(nil), graph.Callers[key]...)
		sort.Strings(out)
		return out
	}
	varinit := "myapp/src/main.c.<varinit:main>"
	want := map[string][]string{
		"myapp/src.LZ4_decompress_safe":         {varinit},
		"myapp/src.LZ4_decompress_fast":         {varinit},
		"myapp/src.LZ4_decompress_safe_partial": {"myapp/src.run"},
		"myapp/src.LZ4_compress_default":        {"myapp/src.run"},
		"myapp/src/main.c.local_decode":         {"myapp/src.run"},
	}
	for key, w := range want {
		if got := callers(key); !equalStrings(got, w) {
			t.Errorf("callers of %s = %v, want %v", key, got, w)
		}
		if _, declared := graph.Functions[key]; declared != (key == "myapp/src/main.c.local_decode") {
			t.Errorf("%s declared = %v", key, declared)
		}
	}
	for _, name := range []string{"BUF_SIZE", "MODE_FAST", "MODE_SAFE", "NULL", "counter", "verbose", "stdout", "table", "mode"} {
		for _, key := range []string{"myapp/src." + name, "myapp/src/main.c." + name} {
			if got := graph.Callers[key]; len(got) > 0 {
				t.Errorf("%s is no function, but has callers %v", key, got)
			}
		}
	}
	res, ok := graph.EdgeResolutions[EdgeResolutionKey(varinit, "myapp/src.LZ4_decompress_safe", EdgeResolution{MethodName: "LZ4_decompress_safe", CallSite: 7, StartCol: 31, EndCol: 50})]
	if !ok || res.Kind != EdgeKindExact {
		t.Errorf("edge <varinit:main> -> LZ4_decompress_safe: resolution %+v (recorded %v), want an exact one at 7:31-50", res, ok)
	}
}

// A C++ function named as a value has a caller. One the project defines
// resolves as a call of the name would (here through the enclosing
// namespace and the class); one it does not define is an edge to the key a
// call of the name would have. A data member, an enumerator and a name of
// std are no function.
func TestCPPAddressTakenFunctions(t *testing.T) {
	t.Parallel()
	graph := buildCPPProject(t, map[string]string{
		"lib/codec.cpp": `namespace app {
int decode(const char *s) { return 0; }
}
`,
		"src/main.cpp": `#include <functional>
#include "lz4.h"

enum class Mode { Fast, Safe };

namespace app {
int decode(const char *s);
using decoder = int (*)(const char *);
static decoder table[] = { &decode, zz::free_decode, LZ4_decompress_safe };

class Runner {
public:
    Runner() : cb_(&Runner::step) {}
    int step() { return limit_; }
    int run() {
        register_cb(&Runner::step, limit_, Mode::Fast, std::cout, [](int n) { return n; });
        auto g = std::bind(&zz::Decoder::decode, nullptr);
        for (auto &h : handlers_) { use(h); }
        return 0;
    }
private:
    int (Runner::*cb_)();
    int limit_ = 8;
    int handlers_[2];
};
}
`,
	})
	callers := func(key string) []string {
		out := append([]string(nil), graph.Callers[key]...)
		sort.Strings(out)
		return out
	}
	varinit := "proj/src/main.cpp.<varinit:main>"
	want := map[string][]string{
		"proj/lib.(app).decode":         {varinit},
		"proj/src.(zz).free_decode":     {varinit},
		"proj/src.LZ4_decompress_safe":  {varinit},
		"proj/src.(app::Runner).step":   {"proj/src.(app::Runner).Runner", "proj/src.(app::Runner).run"},
		"proj/src.(zz::Decoder).decode": {"proj/src.(app::Runner).run"},
	}
	for key, w := range want {
		if got := callers(key); !equalStrings(got, w) {
			t.Errorf("callers of %s = %v, want %v; callers %v", key, got, w, keysOf(graph.Callers))
		}
	}
	for key, refs := range graph.Callers {
		for _, name := range []string{"limit_", "handlers_", "Fast", "cout", "h", "n"} {
			if id, err := ParseFunctionID(key); err == nil && id.Name == name {
				t.Errorf("%s is no function, but has callers %v", key, refs)
			}
		}
	}
}
