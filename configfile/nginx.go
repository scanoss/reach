// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// parseNginx reads nginx.conf syntax: `name args;` directives and `name args {
// ... }` blocks, `#` comments, quoted arguments. The Path holds the enclosing
// block names, then the directive; Value is its arguments joined by a space.
// Sibling blocks of the same name are told apart by line and offset. Text
// nginx would refuse (a stray brace, a missing ';', a name no directive has)
// is an error: prose or JSON holding nginx words is not a config.
func parseNginx(data []byte) ([]Entry, error) {
	lines := newLineIndex(data)
	bom := 0
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		bom = 3
	}
	// Offsets count the BOM, as the file does; columns do not, as in the other formats.
	position := func(off int) (int, int) {
		l, c := lines.position(off)
		if l == 1 {
			c -= bom
		}
		return l, c
	}
	var out []Entry
	var stack, words []string
	first := -1 // offset of the first argument of the current directive
	name := -1  // offset of the directive's name
	var bad error
	flush := func(block bool) {
		if len(words) == 0 {
			if block {
				bad = fmt.Errorf("nginx: unexpected { at offset %d", first)
			}
			return
		}
		if !dataBlock(stack) && !directiveName.MatchString(words[0]) {
			bad = fmt.Errorf("nginx: invalid directive name at offset %d", name) // the word itself may be a secret
		}
		if block {
			if len(stack) >= maxNesting {
				bad = fmt.Errorf("nginx: blocks nested too deep at offset %d", name)
			}
			stack = append(stack, words[0])
		} else if len(out) >= maxEntries {
			bad = errTooManyEntries
		} else {
			e := Entry{Path: append(append([]string{}, stack...), words[0]), Value: strings.Join(words[1:], " ")}
			at := first
			if at < 0 { // a directive with no arguments sits at its name
				at = name
			}
			e.Line, e.Column = position(at)
			e.KeyLine, e.KeyColumn = position(name)
			e.Offset = int64(at)
			out = append(out, e)
		}
		words, first, name = words[:0], -1, -1
	}
	for i := bom; i < len(data); {
		c := data[i]
		switch {
		case c == '#':
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
			i++
		case c == ';':
			flush(false)
			i++
		case c == '{' && !templated(data, i):
			flush(true)
			i++
			if n := len(stack); n > 0 && codeBlock(stack[n-1]) {
				// Code is not nginx syntax: skip to the brace that closes it.
				depth := 1
				for ; i < len(data) && depth > 0; i++ {
					switch data[i] {
					case '{':
						depth++
					case '}':
						depth--
					}
				}
				if depth > 0 {
					return nil, errors.New("nginx: file ends inside a code block")
				}
				stack = stack[:n-1]
			}
		case c == '}':
			if len(words) > 0 || len(stack) == 0 {
				return nil, fmt.Errorf("nginx: unexpected } at offset %d", i)
			}
			stack = stack[:len(stack)-1]
			i++
		default:
			start := i
			var w strings.Builder
			if c == '"' || c == '\'' {
				i++
				for i < len(data) && data[i] != c {
					if data[i] == '\\' && i+1 < len(data) {
						i++
					}
					w.WriteByte(data[i])
					i++
				}
				if i >= len(data) {
					return nil, errors.New("nginx: unterminated quote")
				}
				i++
			} else {
				for i < len(data) && !strings.ContainsRune(" \t\r\n;{}#", rune(data[i])) || templated(data, i) {
					// ${var} and {{ placeholder }} are part of the word.
					end := byte(0)
					switch {
					case data[i] == '$' && i+1 < len(data) && data[i+1] == '{':
						end = '}'
					case templated(data, i):
						end = '}'
					}
					if end == 0 {
						w.WriteByte(data[i])
						i++
						continue
					}
					j := bytes.IndexByte(data[i:], end)
					if templated(data, i) {
						j = bytes.Index(data[i:], []byte("}}")) + 1
					}
					if j <= 0 {
						return nil, errors.New("nginx: unterminated placeholder")
					}
					w.Write(data[i : i+j+1])
					i += j + 1
				}
			}
			if len(words) == 0 {
				name = start
			}
			if len(words) == 1 {
				first = start
				if c == '"' || c == '\'' {
					first++
				}
			}
			words = append(words, w.String())
		}
		if bad != nil {
			return nil, bad
		}
	}
	if len(words) > 0 || len(stack) > 0 {
		return nil, errors.New("nginx: file ends inside a directive or block")
	}
	return out, nil
}

// templated reports whether a {{ placeholder }} starts at i.
func templated(data []byte, i int) bool {
	return i+1 < len(data) && data[i] == '{' && data[i+1] == '{'
}

// directiveName is the shape of every nginx directive name.
var directiveName = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// dataBlock reports whether the innermost block holds data, not directives:
// map keys, MIME types, addresses.
func dataBlock(stack []string) bool {
	if len(stack) == 0 {
		return false
	}
	switch stack[len(stack)-1] {
	case "map", "types", "geo", "split_clients", "charset_map", "match":
		return true
	}
	return false
}

// codeBlock reports whether a block holds Lua code.
func codeBlock(name string) bool {
	return strings.HasSuffix(name, "_by_lua_block")
}

// lineIndex turns byte offsets into 1-based lines and columns.
type lineIndex []int

func newLineIndex(data []byte) lineIndex {
	idx := lineIndex{0}
	for i, c := range data {
		if c == '\n' {
			idx = append(idx, i+1)
		}
	}
	return idx
}

func (idx lineIndex) position(off int) (line, col int) {
	lo, hi := 0, len(idx)-1
	for lo < hi {
		mid := (lo + hi + 1) / 2
		if idx[mid] <= off {
			lo = mid
		} else {
			hi = mid - 1
		}
	}
	return lo + 1, off - idx[lo] + 1
}
