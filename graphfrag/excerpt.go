// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"
)

// excerptCacheBytes bounds the source a SourceExcerpts keeps in memory. Chains
// of one finding, and findings of one file, read the same files, so a file is
// read once while the files in use fit under the bound.
const excerptCacheBytes = 64 << 20

// SourceExcerpts cuts chain-frame excerpts (ExportExcerpt) out of source files.
// It reads only files under one of its roots, after resolving symlinks, so a
// path in a graph cannot make a report quote a file outside them. It is not
// safe for concurrent use.
type SourceExcerpts struct {
	roots    []string
	readFile func(string) ([]byte, error)
	files    map[string]*sourceFile
	// order lists files in the order they were cached, oldest first.
	order []string
	bytes int
}

// sourceFile is one file's text, split into lines, or why it has none.
type sourceFile struct {
	content     []byte
	lineStarts  []int
	unavailable string
}

// NewSourceExcerpts reads excerpts from files under roots (empty roots are
// skipped). readFile is os.ReadFile when nil.
func NewSourceExcerpts(roots []string, readFile func(string) ([]byte, error)) *SourceExcerpts {
	if readFile == nil {
		readFile = os.ReadFile
	}
	x := &SourceExcerpts{readFile: readFile, files: make(map[string]*sourceFile)}
	for _, root := range roots {
		if root == "" {
			continue
		}
		if abs, err := filepath.Abs(root); err == nil {
			root = abs
		}
		if resolved, err := filepath.EvalSymlinks(root); err == nil {
			root = resolved
		}
		x.roots = append(x.roots, root)
	}
	return x
}

// Excerpt returns the window of ExcerptContextLines lines on each side of
// focus in the file at path, each line cut at ExcerptLineMaxRunes runes, or
// the reason there is none (ExcerptNoSource, ExcerptUnreadable,
// ExcerptOutOfRange).
func (x *SourceExcerpts) Excerpt(path string, focus int) (*ExportExcerpt, string) {
	if path == "" {
		return nil, ExcerptNoSource
	}
	file := x.file(path)
	if file.unavailable != "" {
		return nil, file.unavailable
	}
	if focus < 1 || focus > len(file.lineStarts) {
		return nil, ExcerptOutOfRange
	}
	first := max(1, focus-ExcerptContextLines)
	last := min(len(file.lineStarts), focus+ExcerptContextLines)
	out := &ExportExcerpt{StartLine: first, FocusLine: focus, Lines: make([]string, 0, last-first+1)}
	for line := first; line <= last; line++ {
		text, cut := capLine(file.line(line))
		out.Lines = append(out.Lines, text)
		out.Truncated = out.Truncated || cut
	}
	return out, ""
}

func (x *SourceExcerpts) file(path string) *sourceFile {
	if file, ok := x.files[path]; ok {
		return file
	}
	file := x.load(path)
	x.files[path] = file
	x.order = append(x.order, path)
	x.bytes += len(file.content)
	for x.bytes > excerptCacheBytes && len(x.order) > 1 {
		oldest := x.order[0]
		x.order = x.order[1:]
		x.bytes -= len(x.files[oldest].content)
		delete(x.files, oldest)
	}
	return file
}

func (x *SourceExcerpts) load(path string) *sourceFile {
	if abs, err := filepath.Abs(path); err == nil {
		path = abs
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil || !x.allowed(resolved) {
		return &sourceFile{unavailable: ExcerptNoSource}
	}
	content, err := x.readFile(resolved)
	if err != nil {
		return &sourceFile{unavailable: ExcerptUnreadable}
	}
	return &sourceFile{content: content, lineStarts: lineStarts(content)}
}

func (x *SourceExcerpts) allowed(path string) bool {
	for _, root := range x.roots {
		rel, err := filepath.Rel(root, path)
		if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) && !filepath.IsAbs(rel) {
			return true
		}
	}
	return false
}

// lineStarts returns the offset of each line. A final newline ends the last
// line rather than starting an empty one.
func lineStarts(content []byte) []int {
	if len(content) == 0 {
		return nil
	}
	starts := []int{0}
	for i, b := range content {
		if b == '\n' && i+1 < len(content) {
			starts = append(starts, i+1)
		}
	}
	return starts
}

// line returns the 1-based line n without its line ending.
func (f *sourceFile) line(n int) []byte {
	end := len(f.content)
	if n < len(f.lineStarts) {
		end = f.lineStarts[n]
	}
	text := f.content[f.lineStarts[n-1]:end]
	text = bytes.TrimSuffix(text, []byte("\n"))
	return bytes.TrimSuffix(text, []byte("\r"))
}

// capLine keeps the first ExcerptLineMaxRunes runes of a line and reports
// whether it cut any.
func capLine(text []byte) (string, bool) {
	offset := 0
	for runes := 0; offset < len(text); runes++ {
		if runes == ExcerptLineMaxRunes {
			return string(text[:offset]), true
		}
		_, size := utf8.DecodeRune(text[offset:])
		offset += size
	}
	return string(text), false
}

// ExportParameters converts the arguments of a call site to their export
// shape (ExportEntryCall.Parameters); nil when cs is nil or passes none.
func ExportParameters(cs *CallSite) []ExportParameter {
	if cs == nil || len(cs.Parameters) == 0 {
		return nil
	}
	out := make([]ExportParameter, len(cs.Parameters))
	for i := range cs.Parameters {
		out[i] = exportParameter(cs.Parameters[i])
	}
	return out
}
