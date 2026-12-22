// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"bytes"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"text/scanner"

	"github.com/scanoss/reach/skip"
)

type pyBinding struct {
	module, name, impl, file string
	line                     int
}

// AddCPythonExtensions adds native paths from statically registered
// methods. It never imports, compiles or executes the package.
func (b *Builder) AddCPythonExtensions(py *CallGraph, root string) error {
	var methods []pyBinding
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		if skip.ShouldSkipUnder(b.skipMatcher, root, path, d.IsDir()) {
			if d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() || !strings.HasSuffix(path, ".c") || strings.HasSuffix(path, "_test.c") {
			return nil
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.Contains(src, []byte("PyMethodDef")) {
			methods = append(methods, pyMethods(path, src)...)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("callgraph: scan CPython registrations: %w", err)
	}
	if len(methods) == 0 {
		return nil
	}
	native := NewBuilderForEcosystem("c", NewCParser())
	native.SetSkipMatcher(b.skipMatcher)
	cg, err := native.BuildFromDirectories([]PackageDir{{Dir: root}}, nil)
	if err != nil {
		return fmt.Errorf("callgraph: build native graph: %w", err)
	}
	linkPythonMethods(py, cg, methods)
	return nil
}

// Match positional PyModuleDef initializers and literal method tables only.
// Tokenization keeps comments and quoted examples out of the declarations.
var (
	pyInit   = regexp.MustCompile(`\bPyInit_(\w+) \( (?:void )?\) \{ `)
	pyCreate = regexp.MustCompile(`\bPyModule_Create \( & (\w+) \)`)
	pyTable  = regexp.MustCompile(`\bPyMethodDef (\w+) \[ \] = \{ ([^;]*)\} ;`)
	pyRow    = regexp.MustCompile(`\{ "(\w+)" , (?:\( PyCFunction \) )?&? ?(\w+) ,`)
	pyModule = regexp.MustCompile(`\bPyModuleDef (\w+) = \{ PyModuleDef_HEAD_INIT , "([\w.]+)" , [^,{};]+ , [^,{};]+ , (\w+) [,}]`)
)

func pyMethods(path string, src []byte) []pyBinding {
	var s scanner.Scanner
	s.Init(bytes.NewReader(src))
	s.Mode = scanner.ScanIdents | scanner.ScanInts | scanner.ScanStrings | scanner.ScanChars | scanner.ScanComments | scanner.SkipComments
	s.Error = func(*scanner.Scanner, string) {}
	var tokens strings.Builder
	lines := map[int]int{}
	for kind := s.Scan(); kind != scanner.EOF; kind = s.Scan() {
		tok := s.TokenText()
		if kind == scanner.String {
			v, err := strconv.Unquote(tok)
			if err != nil || strings.ContainsAny(v, " \\;{},\"\n\t") {
				tok = "DOC"
			}
		}
		if tok == "{" {
			lines[tokens.Len()] = s.Position.Line
		}
		tokens.WriteString(tok)
		tokens.WriteByte(' ')
	}
	text := tokens.String()
	// Associate each module definition with its own initializer body.
	registered := map[string]string{}
	for _, idx := range pyInit.FindAllStringSubmatchIndex(text, -1) {
		body := text[idx[1]:]
		depth := 1
		for pos, c := range body {
			if c == '{' {
				depth++
			}
			if c == '}' {
				depth--
			}
			if depth == 0 {
				for _, create := range pyCreate.FindAllStringSubmatch(body[:pos], -1) {
					registered[create[1]] = text[idx[2]:idx[3]]
				}
				break
			}
		}
	}
	var out []pyBinding
	for _, m := range pyModule.FindAllStringSubmatch(text, -1) {
		if registered[m[1]] != m[2][strings.LastIndexByte(m[2], '.')+1:] {
			continue
		}
		for _, t := range pyTable.FindAllStringSubmatchIndex(text, -1) {
			if text[t[2]:t[3]] != m[3] {
				continue
			}
			body := text[t[4]:t[5]]
			for _, row := range pyRow.FindAllStringSubmatchIndex(body, -1) {
				out = append(out, pyBinding{m[2], body[row[2]:row[3]], body[row[4]:row[5]], path, lines[t[4]+row[0]]})
			}
		}
	}
	return out
}

func linkPythonMethods(py, cg *CallGraph, methods []pyBinding) {
	byModule := map[string][]pyBinding{}
	for _, m := range methods {
		byModule[m.module] = append(byModule[m.module], m)
	}
	for module, group := range byModule {
		linkPythonModule(py, cg, module, group)
	}
}

func linkPythonModule(py, cg *CallGraph, module string, methods []pyBinding) {
	names := map[string]int{}
	globals := map[string]*FunctionDecl{}
	locals := map[string]*FunctionDecl{}
	for _, f := range cg.Functions {
		names[f.ID.Name]++
		if f.ID.Linkage == LinkageInternal {
			locals[f.FilePath+"#"+f.ID.Name] = f
			continue
		}
		if _, exists := globals[f.ID.Name]; exists {
			globals[f.ID.Name] = nil
		} else {
			globals[f.ID.Name] = f
		}
	}
	lookup := func(file, name string) *FunctionDecl {
		if f := locals[file+"#"+name]; f != nil {
			return f
		}
		return globals[name]
	}
	counts := map[string]int{}
	for _, m := range methods {
		counts[m.module+"."+m.name]++
	}
	if py.Callers == nil {
		py.Callers = map[string][]string{}
	}
	// Use module-qualified identifiers only for unique native names. Keep
	// file scope for collisions with Python exports and other static helpers.
	ids := map[*FunctionDecl]FunctionID{}
	for _, f := range cg.Functions {
		id := FunctionID{Package: module, Name: f.ID.Name}
		if names[id.Name] != 1 || counts[id.String()] != 0 || py.Functions[id.String()] != nil {
			id.Package = module + ".<native>/" + f.ID.Package
		}
		ids[f] = id
	}
	var queue []*FunctionDecl
	seen := map[string]bool{}
	add := func(from *FunctionDecl, to *FunctionDecl, call FunctionCall) {
		key := ids[to].String()
		if !seen[key] {
			if py.Functions[key] != nil {
				return
			}
			seen[key] = true
			clone := *to
			clone.ID = ids[to]
			clone.Calls = nil
			clone.ImplicitCalls = nil
			py.Functions[key] = &clone
			queue = append(queue, to)
		}
		call.Callee = ids[to]
		from.Calls = append(from.Calls, call)
		addCaller(py.Callers, key, from.ID.String())
	}
	for _, m := range methods {
		id := FunctionID{Package: m.module, Name: m.name}
		to := lookup(m.file, m.impl)
		if counts[id.String()] != 1 || py.Functions[id.String()] != nil || to == nil {
			continue
		}
		f := &FunctionDecl{ID: id, FilePath: m.file, StartLine: m.line, EndLine: m.line}
		py.Functions[id.String()] = f
		add(f, to, FunctionCall{Raw: m.impl, FilePath: m.file, Line: m.line})
	}
	for i := 0; i < len(queue); i++ {
		f := queue[i]
		for _, sites := range [][]FunctionCall{f.Calls, f.ImplicitCalls} {
			for _, call := range sites {
				// A reference to a method table does not call all its entries.
				if call.cTableReference || call.Raw == "" || call.Raw != call.Callee.Name {
					continue
				}
				if to := lookup(f.FilePath, call.Raw); to != nil {
					if call.Reference && (to.FilePath != f.FilePath || to.ID.Linkage != LinkageInternal) {
						continue
					}
					add(py.Functions[ids[f].String()], to, call)
				}
			}
		}
	}
}
