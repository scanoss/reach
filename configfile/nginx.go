// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
	"strings"
)

// parseNginx reads nginx.conf syntax: `name args;` directives and `name args {
// ... }` blocks, `#` comments, quoted arguments. The Path holds the enclosing
// block names, then the directive; Value is its arguments joined by a space.
// Sibling blocks of the same name are told apart by line and offset.
func parseNginx(data []byte) []Entry {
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
	flush := func(block bool) {
		if len(words) == 0 {
			return
		}
		if block {
			stack = append(stack, words[0])
		} else {
			e := Entry{Path: append(append([]string{}, stack...), words[0]), Value: strings.Join(words[1:], " ")}
			at := first
			if at < 0 {
				at = len(data)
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
		case c == '{':
			flush(true)
			i++
		case c == '}':
			flush(false)
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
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
				i++
			} else {
				for i < len(data) && !strings.ContainsRune(" \t\r\n;{}#", rune(data[i])) {
					w.WriteByte(data[i])
					i++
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
	}
	return out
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
