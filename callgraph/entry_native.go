// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// entry_native.go recognizes the entry points of C and C++ code besides main:
// the other names a program starts at, the functions a loader or a host
// program looks up by name, and the functions the compiler runs before main
// or at exit. It also tells which functions a library exports, so a tool
// built next to a library does not turn the library's public API into dead
// code (entry_scope.go).

// nativeProgramEntries are the names, besides main, a program starts at.
var nativeProgramEntries = map[string]bool{
	"wmain": true, "_tmain": true, "WinMain": true, "wWinMain": true, "_tWinMain": true,
	"app_main": true, // ESP-IDF
}

// nativeHostEntries are the functions a loader, a host program or an
// interrupt controller calls by name. A library has them too, so none shows
// that its module is a program.
var nativeHostEntries = map[string]bool{
	"DllMain": true, "DllRegisterServer": true, "DllUnregisterServer": true,
	"DllGetClassObject": true, "DllCanUnloadNow": true, "ServiceMain": true,
	"JNI_OnLoad": true, "JNI_OnUnload": true,
	"_PG_init": true, "_PG_fini": true,
	"RedisModule_OnLoad": true, "RedisModule_OnUnload": true,
	"OSSL_provider_init": true, "sqlite3_extension_init": true,
	"pam_sm_authenticate": true, "pam_sm_setcred": true, "pam_sm_acct_mgmt": true,
	"pam_sm_open_session": true, "pam_sm_close_session": true, "pam_sm_chauthtok": true,
	"Reset_Handler": true, "NMI_Handler": true, "HardFault_Handler": true, "SysTick_Handler": true,
	"SVC_Handler": true, "PendSV_Handler": true,
	"vApplicationIdleHook": true, "vApplicationTickHook": true,
}

// nativeHostEntryPattern matches the names a host program builds from the
// name of the module or class it loads.
var nativeHostEntryPattern = regexp.MustCompile(`^(?:Java_\w+|PyInit_\w+|luaopen_\w+|Init_\w+|sqlite3_\w+_init|\w+_IRQHandler)$`)

// nativeFuzzEntries are the functions a fuzzer calls. A fuzz target is a
// test, not a program.
var nativeFuzzEntries = map[string]bool{
	"LLVMFuzzerTestOneInput": true, "LLVMFuzzerInitialize": true, "LLVMFuzzerCustomMutator": true,
}

// nativeEntryMark recognizes an entry point of a C or C++ file by name.
func nativeEntryMark(decl *FunctionDecl) (EntryMark, bool) {
	name := decl.ID.Name
	switch {
	case decl.ID.Type != "" || !isNativeSource(decl.FilePath):
		return EntryMark{}, false
	case nativeProgramEntries[name]:
		return EntryMark{Kind: RootKindMain}, true
	case nativeHostEntries[name] || nativeHostEntryPattern.MatchString(name):
		return EntryMark{Kind: RootKindFrameworkEntry}, true
	}
	return EntryMark{}, false
}

func isNativeSource(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".c" || ext == ".h" || isCPPFile(path)
}

// nativeLoadAttribute matches the attribute that makes a function run before
// main or at exit.
var nativeLoadAttribute = regexp.MustCompile(`__attribute__\s*\(\([^;{]*\b(?:__)?(?:constructor|destructor)(?:__)?\b|\[\[\s*(?:gnu|clang)::(?:constructor|destructor)\b`)

// markNativeLoadFunctions marks the functions of a file whose definition or
// file-scope prototype carries the constructor or destructor attribute. The
// runtime calls them, in a library as in a program.
func markNativeLoadFunctions(root *sitter.Node, src []byte, functions []FunctionDecl) {
	if !bytes.Contains(src, []byte("constructor")) && !bytes.Contains(src, []byte("destructor")) {
		return
	}
	marked := map[string]bool{}
	var visit func(n *sitter.Node)
	visit = func(n *sitter.Node) {
		switch n.Type() {
		case cNodeFunctionDefinition:
			head := n.EndByte()
			if body := n.ChildByFieldName("body"); body != nil {
				head = body.StartByte()
			}
			if nativeLoadAttribute.Match(src[n.StartByte():head]) {
				marked[cDeclaratorName(n.ChildByFieldName("declarator"), src)] = true
			}
			return
		case "declaration":
			if nativeLoadAttribute.Match(src[n.StartByte():n.EndByte()]) {
				marked[cDeclaratorName(n.ChildByFieldName("declarator"), src)] = true
			}
			return
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			visit(n.NamedChild(i))
		}
	}
	visit(root)
	for i := range functions {
		if decl := &functions[i]; decl.ID.Type == "" && marked[decl.ID.Name] {
			markEntry(decl, EntryMark{Kind: RootKindFrameworkEntry})
		}
	}
}

// nativeExportMarker matches what a definition carries when its library
// exports it: the compiler's own spelling, or a macro named for it
// (CURL_EXTERN, OPENSSL_EXPORT, PNGAPI_EXPORT, JNIEXPORT).
var nativeExportMarker = regexp.MustCompile(`__declspec\s*\(\s*dllexport|visibility\s*\(\s*"default"|\b[A-Z][A-Z0-9_]*(?:EXPORT|EXPORTED|EXTERN|KEEPALIVE|_API)\b`)

// nativeExportedByDefinition reports a definition that carries an export
// marker, on its first line or on the lines above it that belong to it.
func nativeExportedByDefinition(lines [][]byte, decl *FunctionDecl) bool {
	if decl.StartLine < 1 || decl.StartLine > len(lines) {
		return false
	}
	return nativeExportMarker.Match(lines[decl.StartLine-1])
}

// nativePublicNames returns which of names a public header under root
// mentions: a header inside a directory named include, where a C library
// keeps the headers it installs.
func nativePublicNames(names map[string]bool, root string) map[string]bool {
	const maxHeaderBytes = 1 << 20
	public := map[string]bool{}
	if root == "" || len(names) == 0 {
		return public
	}
	visit := func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return nil //nolint:nilerr // an unreadable entry only means fewer public names
		}
		if entry.IsDir() {
			if path != root && (strings.HasPrefix(entry.Name(), ".") || configSkipDirs[entry.Name()]) {
				return filepath.SkipDir
			}
			return nil
		}
		if !nativeHeader(path) || !inDirectory(relativeTo(root, path), "include") {
			return nil
		}
		if info, infoErr := entry.Info(); infoErr != nil || info.Size() > maxHeaderBytes {
			return nil
		}
		src, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil
		}
		for _, word := range identifierPattern.FindAll(src, -1) {
			if names[string(word)] {
				public[string(word)] = true
			}
		}
		return nil
	}
	if err := filepath.WalkDir(root, visit); err != nil {
		return public
	}
	return public
}

func nativeHeader(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".h", ".hh", ".hpp", ".hxx", ".h++":
		return true
	}
	return false
}

// sampleDirs hold programs that show, measure or fuzz a library rather than
// being the product.
var sampleDirs = []string{
	"example", "examples", "sample", "samples", "demo", "demos",
	"bench", "benches", "benchmark", "benchmarks",
	"fuzz", "fuzzing", "fuzzers", "fuzz_targets",
}

// sampleProgram reports an entry point of a program that is not the product:
// one in a samples directory below root, a Cargo build script, or, in C and
// C++, a tool that ships with a library. It is an entry point, but it does not
// show that its module is a program: the library next to it keeps its public
// functions as roots.
func sampleProgram(path, root string) bool {
	rel := relativeTo(root, path)
	if inDirectory(rel, sampleDirs...) || filepath.Base(rel) == "build.rs" {
		return true
	}
	return isNativeSource(path) && inDirectory(rel, "contrib", "tools")
}

// relativeTo returns path below root with slashes, or path itself when it is
// not below it.
func relativeTo(root, path string) string {
	if root != "" {
		if rel, err := filepath.Rel(root, absPath(path)); err == nil && !strings.HasPrefix(rel, "..") {
			path = rel
		}
	}
	return filepath.ToSlash(path)
}

// inDirectory reports whether a directory of path has one of names.
func inDirectory(path string, names ...string) bool {
	parts := strings.Split(path, "/")
	for _, part := range parts[:len(parts)-1] {
		for _, name := range names {
			if strings.EqualFold(part, name) {
				return true
			}
		}
	}
	return false
}
