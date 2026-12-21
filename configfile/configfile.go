// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package configfile reads configuration files, certificates and keys into
// generic entries with their position. It knows file formats, not domains:
// the caller says which files to read and decides what an entry means.
package configfile

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/scanoss/reach/skip"
)

// Formats this package reads.
const (
	FormatOpenSSL    = "openssl-cnf"
	FormatPostgreSQL = "postgresql-conf"
	FormatNginx      = "nginx"
	FormatApache     = "apache"
	FormatProperties = "properties"
	FormatJSON       = "json" // JSON with comments and trailing commas (JSONC) too
	FormatPEM        = "pem"
	FormatDER        = "der"
)

// Entry is one setting of a configuration file, one object or array of a
// structured file, or one attribute of a certificate or key. Entries come in
// document order: an object or array comes before what it holds, so two
// objects that share a Path (a duplicated key) are told apart by order and
// Offset.
type Entry struct {
	File      string   // slash path relative to the scanned root
	Line      int      // 1-based; 0 in a binary file
	Column    int      // 1-based column where Value starts; 0 in a binary file
	Offset    int64    // byte offset of Value, or of the certificate or key
	KeyLine   int      // position of the last Path element in the file; 0 when it has none
	KeyColumn int      //
	Format    string   // one of the Format constants
	Document  int      // index of the document in a multi-document file; 0 otherwise
	Block     string   // object inside the file: PEM block index; "" for settings
	Path      []string // sections, nested blocks and key, outermost first
	ValueType string   // what Value is in a typed format; "" in an untyped one
	Value     string   // raw value, never interpreted; "" for an object or array
}

// Types of a value in a typed format (JSON). A Path element under an array
// is its index; under an object, its key.
const (
	ValueTypeObject = "object"
	ValueTypeArray  = "array"
	ValueTypeString = "string"
	ValueTypeNumber = "number"
	ValueTypeBool   = "bool"
	ValueTypeNull   = "null"
)

// Pattern maps the files a glob matches to a format. The first pattern that
// matches a file decides; an empty Format leaves the file out. With Sniff set,
// the pattern decides only for a text file up to SniffBytes that contains
// Sniff; otherwise the next matching pattern is tried.
type Pattern struct {
	Glob   string // slash glob on the relative path; ** matches any directories
	Format string
	Sniff  string
}

// Warning is a file Scan skipped, and why.
type Warning struct {
	File   string
	Reason string
}

// Options tune Scan.
type Options struct {
	Patterns []Pattern
	// FormatOf decides for files no pattern matches; nil reads none of them.
	FormatOf func(rel string) string
	Skip     skip.SkipMatcher // paths to leave out, as the code scan does
	MaxBytes int64            // largest file read; 0 means DefaultMaxBytes
}

// DefaultMaxBytes is the largest file Scan reads by default.
const DefaultMaxBytes = 4 << 20

// SniffBytes is the largest file read to look for Pattern.Sniff.
const SniffBytes = 64 << 10

// Scan walks root and returns the entries of every file opts selects, in path
// order. A file it cannot read is reported as a warning, never an error.
func Scan(root string, opts Options) ([]Entry, []Warning, error) {
	maxBytes := opts.MaxBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxBytes
	}
	info, err := os.Stat(root)
	if err != nil {
		return nil, nil, err
	}
	var out []Entry
	var warnings []Warning
	visit := func(p, rel string, size int64) {
		format, data, reason := opts.choose(p, rel, size, maxBytes)
		if format != "" && reason == "" {
			var entries []Entry
			var err error
			if entries, err = Parse(format, rel, data); err != nil {
				reason = err.Error()
			}
			out = append(out, entries...)
		}
		if reason != "" {
			warnings = append(warnings, Warning{File: rel, Reason: reason})
		}
	}
	if !info.IsDir() {
		visit(root, filepath.ToSlash(filepath.Base(root)), info.Size())
		return out, warnings, nil
	}
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, walkErr error) error {
		rel := relPath(root, p)
		if walkErr != nil {
			if p == root {
				return walkErr
			}
			warnings = append(warnings, Warning{File: rel, Reason: walkErr.Error()})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if p != root && opts.Skip != nil && skip.ShouldSkipUnder(opts.Skip, root, p, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			warnings = append(warnings, Warning{File: rel, Reason: err.Error()})
			return nil
		}
		visit(p, rel, fi.Size())
		return nil
	})
	sort.SliceStable(out, func(i, j int) bool { return out[i].File < out[j].File })
	return out, warnings, err
}

// choose returns the format of the first pattern that decides for rel, with
// the file's bytes, or why the file could not be read.
func (o Options) choose(p, rel string, size, maxBytes int64) (string, []byte, string) {
	var data []byte
	read := false
	load := func() string {
		if read {
			return ""
		}
		read = true
		if size > maxBytes {
			return fmt.Sprintf("larger than %d bytes", maxBytes)
		}
		var err error
		if data, err = readAtMost(p, maxBytes); err != nil {
			return err.Error()
		}
		return ""
	}
	for _, pat := range o.Patterns {
		if !MatchGlob(pat.Glob, rel) {
			continue
		}
		if pat.Format == "" {
			return "", nil, ""
		}
		if pat.Sniff == "" {
			reason := load()
			return pat.Format, data, reason
		}
		if size > SniffBytes {
			continue
		}
		if reason := load(); reason != "" {
			return "", nil, reason
		}
		if looksLikeText(data) && bytes.Contains(data, []byte(pat.Sniff)) {
			return pat.Format, data, ""
		}
	}
	if o.FormatOf != nil {
		if format := o.FormatOf(rel); format != "" {
			reason := load()
			return format, data, reason
		}
	}
	return "", nil, ""
}

// MatchGlob reports whether the slash path rel matches glob, where ** matches
// zero or more directories and every other segment follows path.Match.
func MatchGlob(glob, rel string) bool {
	return matchSegments(strings.Split(glob, "/"), strings.Split(rel, "/"))
}

func matchSegments(g, p []string) bool {
	for len(g) > 0 {
		if g[0] == "**" {
			for i := 0; i <= len(p); i++ {
				if matchSegments(g[1:], p[i:]) {
					return true
				}
			}
			return false
		}
		if len(p) == 0 {
			return false
		}
		if ok, _ := path.Match(g[0], p[0]); !ok {
			return false
		}
		g, p = g[1:], p[1:]
	}
	return len(p) == 0
}

func relPath(root, p string) string {
	rel, err := filepath.Rel(root, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(rel)
}

func readAtMost(p string, maxBytes int64) ([]byte, error) {
	f, err := os.Open(p) // #nosec G304 -- a file under the root the caller scans.
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, errors.New("file grew past the size limit while reading")
	}
	return data, nil
}

func looksLikeText(data []byte) bool {
	head := data
	if len(head) > 8192 {
		head = head[:8192]
	}
	return !bytes.Contains(head, []byte{0})
}

// Parse reads the content of a file in format; rel is the File its entries
// carry. A file a structured format cannot parse yields no entries and the
// error: half a document is not read as if it were whole.
func Parse(format, rel string, data []byte) ([]Entry, error) {
	var out []Entry
	var err error
	switch format {
	case FormatOpenSSL:
		out = parseOpenSSL(data)
	case FormatPostgreSQL:
		out = parsePostgreSQL(data)
	case FormatNginx:
		out, err = parseNginx(data)
		if err != nil {
			return nil, err
		}
	case FormatApache:
		out = parseApache(data)
	case FormatProperties:
		out = parseProperties(data)
	case FormatJSON:
		out, err = parseJSON(data)
		if err != nil {
			return nil, err
		}
	case FormatPEM, FormatDER:
		if bytes.Contains(data, []byte(pemBegin)) {
			out = parsePEM(data)
		} else {
			out = parseDERFile(data) // DER content whatever the file is named
		}
	}
	for i := range out {
		out[i].File = rel
		if out[i].Format == "" {
			out[i].Format = format
		}
	}
	return out, nil
}
