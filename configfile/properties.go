// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"strconv"
	"strings"
)

// parseProperties reads java.util.Properties syntax: `key=value`, `key:value`
// or `key value`, `#` and `!` comments, backslash continuation and escapes.
// The key is one Path element, as written: dots are not split.
func parseProperties(data []byte) []Entry {
	var out []Entry
	for _, l := range propertyLines(data) {
		t := strings.TrimLeft(l.text, " \t\f")
		if t == "" || t[0] == '#' || t[0] == '!' {
			continue
		}
		lead := len(l.text) - len(t)
		end := 0
		for end < len(t) {
			c := t[end]
			if c == '\\' {
				end += 2
				continue
			}
			if c == '=' || c == ':' || c == ' ' || c == '\t' || c == '\f' {
				break
			}
			end++
		}
		if end > len(t) {
			end = len(t)
		}
		rest := end
		for rest < len(t) && (t[rest] == ' ' || t[rest] == '\t' || t[rest] == '\f') {
			rest++
		}
		if rest < len(t) && (t[rest] == '=' || t[rest] == ':') {
			rest++
		}
		for rest < len(t) && (t[rest] == ' ' || t[rest] == '\t' || t[rest] == '\f') {
			rest++
		}
		out = append(out, setting(l, lead+1, lead+rest+1, unescapeProperty(t[rest:]), unescapeProperty(t[:end])))
	}
	return out
}

// propertyLines joins lines ending in an odd number of backslashes, dropping
// the leading blanks of each continuation line.
func propertyLines(data []byte) []line {
	var out []line
	var cur *line
	for _, l := range splitLines(data, false) {
		text := l.text
		if cur != nil {
			text = strings.TrimLeft(text, " \t\f")
			cur.segs = append(cur.segs, seg{at: len(cur.text), no: l.no, off: l.off + int64(len(l.text)-len(text))})
		}
		n := len(text) - len(strings.TrimRight(text, `\`))
		cont := n%2 == 1
		if cont {
			text = text[:len(text)-1]
		}
		if cur == nil {
			l.text = text
			cur = &l
		} else {
			cur.text += text
		}
		if !cont {
			out = append(out, *cur)
			cur = nil
		}
	}
	if cur != nil {
		out = append(out, *cur)
	}
	return out
}

func unescapeProperty(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' || i+1 == len(s) {
			b.WriteByte(s[i])
			continue
		}
		i++
		switch s[i] {
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			if i+4 < len(s) {
				if r, err := strconv.ParseUint(s[i+1:i+5], 16, 32); err == nil {
					b.WriteRune(rune(r))
					i += 4
					continue
				}
			}
			b.WriteByte('u')
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}
