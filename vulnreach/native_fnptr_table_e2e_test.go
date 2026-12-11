// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import "testing"

// lz4TableLib is lz4Lib with a public decoder no card names, dispatching to the sink
// through a file-scope table, as libpcap's pcap_fopen_offline reaches
// pcap_ng_check_header through check_headers[] (CVE-2019-15165). A
// component's <varinit:file> is no root, so the edge has to come from the
// function that reads the table.
func lz4TableLib(table, call string) map[string]string {
	lib := map[string]string{}
	for k, v := range lz4Lib {
		lib[k] = v
	}
	lib["lib/lz4.c"] = `#include "lz4.h"
typedef int (*decoder_fn)(const char*, char*, int, int);
struct ops { int flags; decoder_fn decode; };
static int read_byte(const char* p) { return p[0]; }
static int LZ4_decompress_generic(const char* src, char* dst, int srcSize, int dstCapacity) {
	return read_byte(src) + srcSize + dstCapacity;
}
` + table + `
int LZ4_decompress_safe(const char* src, char* dst, int srcSize, int dstCapacity) {
	return LZ4_decompress_generic(src, dst, srcSize, dstCapacity);
}
int LZ4_decompress_any(const char* src, char* dst, int srcSize, int dstCapacity) {
	return ` + call + `;
}
int LZ4_compressBound(int inputSize) { return inputSize + 16; }
`
	return lib
}

var lz4TableApp = map[string]string{
	"src/main.c": `#include "lz4.h"
int LZ4_decompress_any(const char* src, char* dst, int srcSize, int dstCapacity);
int main(void) { char d[4]; return LZ4_decompress_any("x", d, 1, 4); }
`,
}

func TestNativeLibraryFunctionPointerTableIsReachable(t *testing.T) {
	cases := []struct{ name, table, call string }{
		{"array", `static decoder_fn decoders[] = { LZ4_decompress_generic };`, `(*decoders[0])(src, dst, srcSize, dstCapacity)`},
		{"array of address", `static const decoder_fn decoders[2] = { &LZ4_decompress_generic, 0 };`, `decoders[0](src, dst, srcSize, dstCapacity)`},
		{"struct", `static const struct ops lz4_ops = { 0, LZ4_decompress_generic };`, `lz4_ops.decode(src, dst, srcSize, dstCapacity)`},
		{"designated struct", `static const struct ops lz4_ops = { .decode = LZ4_decompress_generic };`, `(&lz4_ops)->decode(src, dst, srcSize, dstCapacity)`},
		{"array of function pointers", `static int (*decoders[])(const char*, char*, int, int) = { LZ4_decompress_generic, 0 };`, `(*decoders[0])(src, dst, srcSize, dstCapacity)`},
		{"table of tables", `static const struct ops lz4_ops = { 0, LZ4_decompress_generic };
static const struct ops *all_ops[] = { &lz4_ops };`, `all_ops[0]->decode(src, dst, srcSize, dstCapacity)`},
		{"array of structs", `static const struct ops all_ops[] = { { 1, LZ4_decompress_generic } };`, `all_ops[0].decode(src, dst, srcSize, dstCapacity)`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			lib := lz4TableLib(tc.table, tc.call)
			v := verdictOf(t, nativeVerdicts(t, lz4TableApp, map[ComponentKey]map[string]string{lz4Key: lib}, lz4Card(t)), "CVE-2021-3520")
			if v.Verdict != Reachable {
				t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
			}
			chainTo(t, v, "myapp/src.main", "lz4/lib.LZ4_decompress_any", "lz4/lib/lz4.c.LZ4_decompress_generic")
		})
	}
}

// A table the library never reads holds the sink, but no function the
// application reaches reads it: unreachable, as before.
func TestNativeLibraryUnreadFunctionPointerTableIsUnreachable(t *testing.T) {
	lib := lz4TableLib(`static decoder_fn decoders[] = { LZ4_decompress_generic };`, `srcSize + dstCapacity`)
	v := verdictOf(t, nativeVerdicts(t, lz4TableApp, map[ComponentKey]map[string]string{lz4Key: lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Unreachable {
		t.Fatalf("verdict %s (%s), want unreachable; %+v", v.Verdict, v.Reason, v)
	}
}

// libpcap's own shape: a table of pointers to functions that return a
// pointer, `static pcap_t *(*check_headers[])(...) = { pcap_check_header,
// pcap_ng_check_header };`, read by a loop.
func TestNativeLibraryPointerReturningTableIsReachable(t *testing.T) {
	lib := lz4TableLib(`static const char *decode_one(const char* src, char* dst, int srcSize, int dstCapacity) {
	return LZ4_decompress_generic(src, dst, srcSize, dstCapacity) ? src : 0;
}
static const char *(*decoders[])(const char*, char*, int, int) = {
	decode_one,
	0
};
#define N_DECODERS (sizeof decoders / sizeof decoders[0])`, `(*decoders[srcSize % N_DECODERS])(src, dst, srcSize, dstCapacity) != 0`)
	v := verdictOf(t, nativeVerdicts(t, lz4TableApp, map[ComponentKey]map[string]string{lz4Key: lib}, lz4Card(t)), "CVE-2021-3520")
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s), want reachable; %+v", v.Verdict, v.Reason, v)
	}
	chainTo(t, v, "myapp/src.main", "lz4/lib.LZ4_decompress_any", "lz4/lib/lz4.c.decode_one", "lz4/lib/lz4.c.LZ4_decompress_generic")
}
