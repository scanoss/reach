// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
	"errors"
	"strings"
)

// line is one logical line: physical lines joined by a trailing backslash.
type line struct {
	text string
	no   int   // 1-based number of its first physical line
	off  int64 // byte offset of its first character
	segs []seg // where each joined physical line starts in text
}

// seg is a physical line joined into a logical one.
type seg struct {
	at  int // index in line.text
	no  int
	off int64
}

// locate returns the physical line, column and offset of text[i].
func (l line) locate(i int) (no, col int, off int64) {
	s := seg{at: 0, no: l.no, off: l.off}
	for _, x := range l.segs {
		if x.at <= i {
			s = x
		}
	}
	return s.no, i - s.at + 1, s.off + int64(i-s.at)
}

// splitLines returns the lines of data, without a UTF-8 BOM or CR; when join
// is set, a line ending in a backslash continues on the next one.
func splitLines(data []byte, join bool) []line {
	bom := int64(0)
	if bytes.HasPrefix(data, []byte("\xef\xbb\xbf")) {
		data, bom = data[3:], 3
	}
	var out []line
	var cur strings.Builder
	var segs []seg
	start, startOff, off := 0, int64(0), bom
	for i, raw := range strings.Split(string(data), "\n") {
		lineOff := off
		off += int64(len(raw)) + 1
		raw = strings.TrimSuffix(raw, "\r")
		if cur.Len() == 0 && segs == nil {
			start, startOff = i+1, lineOff
		} else {
			segs = append(segs, seg{at: cur.Len(), no: i + 1, off: lineOff})
		}
		if join && strings.HasSuffix(raw, `\`) && !strings.HasSuffix(raw, `\\`) {
			cur.WriteString(raw[:len(raw)-1])
			continue
		}
		cur.WriteString(raw)
		out = append(out, line{text: cur.String(), no: start, off: startOff, segs: segs})
		cur.Reset()
		segs = nil
	}
	if cur.Len() > 0 {
		out = append(out, line{text: cur.String(), no: start, off: startOff, segs: segs})
	}
	return out
}

// setting is an entry whose key starts at 1-based column keyCol of l.text and
// whose value starts at column col.
func setting(l line, keyCol, col int, value string, path ...string) Entry {
	no, c, off := l.locate(col - 1)
	keyNo, kc, _ := l.locate(keyCol - 1)
	return Entry{Line: no, Column: c, Offset: off, KeyLine: keyNo, KeyColumn: kc, Path: path, Value: value}
}

// parseOpenSSL reads OpenSSL's config(5) syntax: [sections], name = value,
// `#` comments, quoted values. Directives (.include, .pragma) are kept as
// entries whose key starts with a dot; variables are not expanded. A setting
// outside any section has a one-element Path.
func parseOpenSSL(data []byte) []Entry {
	var out []Entry
	section := ""
	for _, l := range splitLines(data, true) {
		body := cutComment(l.text, true)
		t := strings.TrimSpace(body)
		if t == "" {
			continue
		}
		if t[0] == '[' && t[len(t)-1] == ']' {
			section = strings.TrimSpace(t[1 : len(t)-1])
			continue
		}
		lead := len(body) - len(strings.TrimLeft(body, " \t"))
		var key string
		var from int
		if strings.HasPrefix(t, ".") { // .include path, .include = path, .pragma ...
			end := strings.IndexAny(t, " \t=")
			if end < 0 {
				continue
			}
			key, from = t[:end], lead+end
		} else {
			eq := strings.IndexByte(body, '=')
			if eq < 0 {
				continue
			}
			key, from = strings.TrimSpace(body[:eq]), eq
		}
		if key == "" {
			continue
		}
		rest := strings.TrimPrefix(strings.TrimLeft(body[from:], " \t"), "=")
		value, col := valueAt(body, len(body)-len(rest))
		value, col = unquote(value, col)
		if section == "" {
			out = append(out, setting(l, lead+1, col, value, key))
		} else {
			out = append(out, setting(l, lead+1, col, value, section, key))
		}
	}
	return out
}

// parsePostgreSQL reads postgresql.conf: `name = value` or `name value`, the
// value optionally single-quoted with ” for a quote; include directives are
// entries like any other.
func parsePostgreSQL(data []byte) []Entry {
	var out []Entry
	for _, l := range splitLines(data, false) {
		body := cutComment(l.text, false)
		t := strings.TrimLeft(body, " \t")
		if strings.TrimSpace(t) == "" {
			continue
		}
		start := len(body) - len(t)
		end := strings.IndexAny(t, " \t=")
		if end <= 0 {
			continue
		}
		rest := start + end
		for rest < len(body) && (body[rest] == ' ' || body[rest] == '\t' || body[rest] == '=') {
			rest++
		}
		value, col := valueAt(body, rest)
		if len(value) >= 2 && value[0] == '\'' && value[len(value)-1] == '\'' {
			value, col = strings.ReplaceAll(value[1:len(value)-1], "''", "'"), col+1
		}
		out = append(out, setting(l, start+1, col, value, t[:end]))
	}
	return out
}

// parseApache reads httpd.conf syntax: `Directive args`, <Section args> ...
// </Section> nesting, `#` comments on their own line, backslash continuation.
// The Path holds the enclosing section names, then the directive.
func parseApache(data []byte) ([]Entry, error) {
	var out []Entry
	var stack []string
	for _, l := range splitLines(data, true) {
		t := strings.TrimSpace(l.text)
		if t == "" || t[0] == '#' {
			continue
		}
		if strings.HasPrefix(t, "</") {
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
			continue
		}
		if t[0] == '<' && strings.HasSuffix(t, ">") {
			if len(stack) >= maxNesting {
				return nil, errors.New("apache: sections nested too deep")
			}
			name, _, _ := strings.Cut(strings.TrimSpace(t[1:len(t)-1]), " ")
			stack = append(stack, name)
			continue
		}
		lead := len(l.text) - len(strings.TrimLeft(l.text, " \t"))
		name, _, _ := strings.Cut(t, " ")
		name, _, _ = strings.Cut(name, "\t")
		value, col := valueAt(l.text, lead+len(name))
		if len(out) >= maxEntries {
			return nil, errTooManyEntries
		}
		out = append(out, setting(l, lead+1, col, value, append(append([]string{}, stack...), name)...))
	}
	return out, nil
}

// cutComment drops a `#` comment outside quotes; OpenSSL also honours
// backslash escapes and double quotes.
func cutComment(s string, openssl bool) string {
	var quote byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case openssl && c == '\\':
			i++
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || (openssl && c == '"'):
			quote = c
		case c == '#':
			return s[:i]
		}
	}
	return s
}

// valueAt returns s[from:] trimmed and the 1-based column it starts at.
func valueAt(s string, from int) (string, int) {
	if from > len(s) {
		return "", len(s) + 1
	}
	rest := s[from:]
	lead := len(rest) - len(strings.TrimLeft(rest, " \t"))
	return strings.TrimSpace(rest), from + lead + 1
}

// unquote drops matching outer quotes, moving the column past the opening one.
func unquote(value string, col int) (string, int) {
	if len(value) >= 2 && (value[0] == '"' || value[0] == '\'') && value[len(value)-1] == value[0] {
		return value[1 : len(value)-1], col + 1
	}
	return value, col
}
