// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import "testing"

// An application that reaches lz4's decoder only through a table of
// function pointers: the table's <varinit:main> names LZ4_decompress_safe as
// an address_taken external call (graph-algo-c-5), which the native link
// joins to the library like a call.
func TestNativeAddressTakenTableIsReachable(t *testing.T) {
	app := map[string]string{
		"src/main.c": `#include "lz4.h"
typedef int (*decoder_fn)(const char*, char*, int, int);
static decoder_fn table[] = { LZ4_decompress_safe };
int main(void) { char d[4]; return table[0]("x", d, 1, 4); }
`,
	}
	v := verdictOf(t, nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
	chainTo(t, v, "myapp/src/main.c.<varinit:main>", "lz4/lib.LZ4_decompress_safe", "lz4/lib/lz4.c.LZ4_decompress_generic")
}

// A callback registered with a function the application defines reaches the
// library the same way, from the function that hands it out.
func TestNativeAddressTakenCallbackIsReachable(t *testing.T) {
	app := map[string]string{
		"src/main.c": `#include "lz4.h"
typedef int (*decoder_fn)(const char*, char*, int, int);
static int run(decoder_fn f) { char d[4]; return f("x", d, 1, 4); }
int main(void) { return run(LZ4_decompress_safe); }
`,
	}
	v := verdictOf(t, nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
	chainTo(t, v, "myapp/src.main", "lz4/lib.LZ4_decompress_safe", "lz4/lib/lz4.c.LZ4_decompress_generic")
}

// A table naming only functions that never decode links the library but not
// the sink: unreachable.
func TestNativeAddressTakenTableWithoutTheSinkIsUnreachable(t *testing.T) {
	app := map[string]string{
		"src/main.c": `#include "lz4.h"
typedef int (*bound_fn)(int);
static bound_fn table[] = { LZ4_compressBound };
int main(void) { return table[0](64); }
`,
	}
	v := verdictOf(t, nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Unreachable {
		t.Fatalf("verdict %s (%s), want unreachable; %+v", v.Verdict, v.Reason, v)
	}
}

// A file-scope table counts as used whether or not code reads it
// (graph-algo-c-2: <varinit:file> is always a root, as a rapid type analysis
// would have it), so a table nothing indexes still makes the sink reachable:
// over-approximation, never a false unreachable.
func TestNativeAddressTakenUnreadTableStillCounts(t *testing.T) {
	app := map[string]string{
		"src/main.c": `#include "lz4.h"
typedef int (*decoder_fn)(const char*, char*, int, int);
static decoder_fn table[] = { LZ4_decompress_safe };
int main(void) { return 0; }
`,
	}
	v := verdictOf(t, nativeVerdicts(t, app, map[ComponentKey]map[string]string{lz4Key: lz4Lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
}
