// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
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
	position := lines.position // offsets and columns count the BOM, as in the other formats
	var out []Entry
	var stack, words []string
	first := -1 // offset of the first argument of the current directive
	name := -1  // offset of the directive's name
	var bad error
	flush := func(block bool, at int) {
		if len(words) == 0 {
			if block {
				bad = fmt.Errorf("nginx: unexpected { at offset %d", at)
			}
			return
		}
		// A $variable line sits in a block that holds data, a module's included.
		variable := len(stack) > 0 && strings.HasPrefix(words[0], "$")
		if !dataBlock(stack) && !variable && !directiveName.MatchString(words[0]) {
			bad = fmt.Errorf("nginx: invalid directive name at offset %d", name) // the word itself may be a secret
		}
		if block {
			if len(stack) >= maxNesting {
				bad = fmt.Errorf("nginx: blocks nested too deep at offset %d", name)
			}
			stack = append(stack, words[0])
		} else if len(out) >= maxEntries {
			bad = fmt.Errorf("nginx: %w at offset %d", errTooManyEntries, name)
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
			flush(false, i)
			i++
		case c == '{' && !templated(data, i):
			flush(true, i)
			if bad != nil {
				return nil, bad
			}
			i++
			if n := len(stack); n > 0 && codeBlock(stack[n-1]) {
				// Code is not nginx syntax: skip to the brace that closes it.
				end, err := skipLua(data, i)
				if err != nil {
					return nil, err
				}
				i = end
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
						unescape(&w, data[i+1])
						i += 2
						continue
					}
					w.WriteByte(data[i])
					i++
				}
				if i >= len(data) {
					return nil, fmt.Errorf("nginx: unterminated quote at offset %d", start)
				}
				i++
			} else {
				// A # inside a word is part of it: only a word that starts with one is a comment.
				for i < len(data) && !strings.ContainsRune(" \t\r\n;{}", rune(data[i])) || templated(data, i) {
					if data[i] == '\\' && i+1 < len(data) {
						unescape(&w, data[i+1])
						i += 2
						continue
					}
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
						return nil, fmt.Errorf("nginx: unterminated placeholder at offset %d", i)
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
		return nil, fmt.Errorf("nginx: file ends inside a directive or block at offset %d", len(data))
	}
	return out, nil
}

// unescape writes what nginx reads for a backslash and c: the quote or the
// backslash alone, a tab, CR or LF, and any other pair as written.
func unescape(w *strings.Builder, c byte) {
	switch c {
	case '"', '\'', '\\':
		w.WriteByte(c)
	case 't':
		w.WriteByte('\t')
	case 'r':
		w.WriteByte('\r')
	case 'n':
		w.WriteByte('\n')
	default:
		w.WriteByte('\\')
		w.WriteByte(c)
	}
}

// skipLua returns the offset after the brace that closes the Lua code
// starting at i, skipping Lua strings and comments, whose braces are text.
func skipLua(data []byte, i int) (int, error) {
	start, depth := i, 1
	for i < len(data) {
		c := data[i]
		switch {
		case c == '{':
			depth++
		case c == '}':
			if depth--; depth == 0 {
				return i + 1, nil
			}
		case c == '"' || c == '\'':
			for i++; i < len(data) && data[i] != c && data[i] != '\n'; i++ {
				if data[i] == '\\' {
					i++
				}
			}
		case c == '-' && i+1 < len(data) && data[i+1] == '-':
			i += 2
			if n := luaLongBracket(data, i); n >= 0 {
				i = luaLongEnd(data, i, n)
				continue
			}
			for i < len(data) && data[i] != '\n' {
				i++
			}
		case c == '[':
			if n := luaLongBracket(data, i); n >= 0 {
				i = luaLongEnd(data, i, n)
				continue
			}
		}
		i++
	}
	return 0, fmt.Errorf("nginx: file ends inside a code block at offset %d", start)
}

// luaLongBracket returns the level of a Lua long bracket ([[, [=[, ...) at i, or -1.
func luaLongBracket(data []byte, i int) int {
	if i >= len(data) || data[i] != '[' {
		return -1
	}
	n := 0
	for j := i + 1; j < len(data); j++ {
		switch data[j] {
		case '=':
			n++
		case '[':
			return n
		default:
			return -1
		}
	}
	return -1
}

// luaLongEnd returns the offset after the long bracket of level n opened at i.
func luaLongEnd(data []byte, i, n int) int {
	end := "]" + strings.Repeat("=", n) + "]"
	if j := bytes.Index(data[i+n+2:], []byte(end)); j >= 0 {
		return i + n + 2 + j + len(end)
	}
	return len(data)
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
