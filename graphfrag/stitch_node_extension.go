// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "strings"

// nodeSpecifierExtensions are the source extensions a deep specifier may be
// written with (`require('qs/lib/parse.js')`, `import b from 'pkg/index.js'`).
var nodeSpecifierExtensions = []string{".js", ".mjs", ".cjs", ".jsx", ".ts", ".mts", ".cts", ".tsx"}

// nodeWrittenExtension resolves a Node call into a dependency that a deep
// specifier spelled with the file's extension. A Node graph keys a module by
// its path without the extension (`qs/lib/parse`), while the caller keys the
// call by the specifier as written (`qs/lib/parse.js.default`), so the call
// joined nothing and the module read unreachable. ESM requires the extension,
// so this was every deep ESM import. The written target is tried first: a
// module kept apart from a sibling of the same stem holds its extension in
// its key.
func nodeWrittenExtension(resolve edgeResolver) edgeResolver {
	return func(e callEdge) edgeTargets {
		targets := resolve(e)
		if len(targets.nodes) > 0 || e.internal {
			return targets
		}
		trimmed, ok := trimNodeSpecifierExtension(e.target)
		if !ok {
			return targets
		}
		retry := e
		retry.target = trimmed
		if canonical, ok := trimNodeSpecifierExtension(e.targetCanonicalSignature); ok {
			retry.targetCanonicalSignature = canonical
		}
		if again := resolve(retry); len(again.nodes) > 0 {
			return again
		}
		return targets
	}
}

// trimNodeSpecifierExtension drops a source extension from the module part
// of a Node function key whose module is a deep path: `qs/lib/parse.js.default`
// is `qs/lib/parse.default`. The module part ends at the first dot after its
// last slash that the extension starts; a key with no slash in its module
// (`highlight.js.default`, a package named with a dot) is left alone.
func trimNodeSpecifierExtension(key string) (string, bool) {
	module := key
	if paren := strings.Index(key, ".("); paren >= 0 {
		module = key[:paren]
	}
	slash := strings.LastIndex(module, "/")
	if slash < 0 {
		return "", false
	}
	tail := key[slash+1:]
	for _, ext := range nodeSpecifierExtensions {
		at := strings.Index(tail, ext+".")
		if at <= 0 {
			continue
		}
		return key[:slash+1] + tail[:at] + tail[at+len(ext):], true
	}
	return "", false
}
