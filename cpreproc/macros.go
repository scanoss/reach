// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cpreproc

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// FunctionMacros indexes the function-like macros of C or C++ source
// (`#define NAME(params) body`): each name maps to the identifiers its body
// calls, in order, without the parameters. A call written through such a
// macro is a call to the macro's name in the graph; the stitch expands it one
// level with this index (graphfrag StitchOptions.NativeMacros). An
// object-like macro whose body is one identifier (`#define api isvcd_api`)
// is an alias: a call through it calls that identifier. Other object-like
// macros, token pasting and stringizing are not read.
func FunctionMacros(src string) map[string][]string {
	out := map[string][]string{}
	addFunctionMacros(out, src)
	return out
}

// FunctionMacrosInDir is FunctionMacros over every C or C++ file under dir. A
// name defined more than once calls what any of its definitions calls.
func FunctionMacrosInDir(dir string) (map[string][]string, error) {
	out := map[string][]string{}
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !IsCFile(path) {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		addFunctionMacros(out, string(data))
		return nil
	})
	return out, err
}

var (
	defineRe = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)\(([^)]*)\)(.*)$`)
	aliasRe  = regexp.MustCompile(`^\s*#\s*define\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*$`)
	calledRe = regexp.MustCompile(`([A-Za-z_]\w*)\s*\(`)
)

// cKeywords are words a macro body writes before "(" that call nothing.
var cKeywords = map[string]bool{
	"if": true, "while": true, "for": true, "switch": true, "return": true,
	"sizeof": true, "alignof": true, "_Alignof": true, "typeof": true, "__typeof__": true,
	"defined": true, "do": true, "else": true, "case": true, "decltype": true,
	"static_cast": true, "const_cast": true, "reinterpret_cast": true, "dynamic_cast": true,
}

func addFunctionMacros(out map[string][]string, src string) {
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		line := lines[i]
		for strings.HasSuffix(line, "\\") && i+1 < len(lines) {
			i++
			line = strings.TrimSuffix(line, "\\") + " " + lines[i]
		}
		if a := aliasRe.FindStringSubmatch(stripComments(line)); a != nil {
			addAlias(out, a[1], a[2])
			continue
		}
		m := defineRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		name, body := m[1], stripComments(m[3])
		params := map[string]bool{}
		for _, p := range strings.Split(m[2], ",") {
			params[strings.TrimSpace(p)] = true
		}
		for _, c := range calledRe.FindAllStringSubmatch(body, -1) {
			callee := c[1]
			if params[callee] || cKeywords[callee] || callee == name || slices.Contains(out[name], callee) {
				continue
			}
			out[name] = append(out[name], callee)
		}
		if _, ok := out[name]; !ok {
			out[name] = nil
		}
	}
}

// addAlias records `#define name target` as a macro calling target. A
// keyword or a type word (`#define INLINE inline`, `#define BOOL int`) calls
// nothing and is skipped.
func addAlias(out map[string][]string, name, target string) {
	if name == target || cKeywords[target] || cTypeWords[target] || slices.Contains(out[name], target) {
		return
	}
	out[name] = append(out[name], target)
}

// cTypeWords are the C and C++ keywords an object-like macro aliases that
// name no function.
var cTypeWords = map[string]bool{
	"inline": true, "__inline": true, "__inline__": true, "static": true, "extern": true,
	"const": true, "volatile": true, "register": true, "restrict": true, "__restrict": true,
	"void": true, "char": true, "short": true, "int": true, "long": true, "float": true,
	"double": true, "signed": true, "unsigned": true, "bool": true, "_Bool": true,
	"struct": true, "union": true, "enum": true, "class": true, "typename": true,
	"constexpr": true, "noexcept": true, "virtual": true, "explicit": true, "auto": true,
	"nullptr": true, "true": true, "false": true, "NULL": true,
}

// stripComments drops /* */ and // comments from one logical line.
func stripComments(s string) string {
	for {
		open := strings.Index(s, "/*")
		if open < 0 {
			break
		}
		end := strings.Index(s[open+2:], "*/")
		if end < 0 {
			s = s[:open]
			break
		}
		s = s[:open] + " " + s[open+2+end+2:]
	}
	if i := strings.Index(s, "//"); i >= 0 {
		s = s[:i]
	}
	return s
}
