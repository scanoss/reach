// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
	"encoding/json"
	"strconv"
)

// parseJSON reads JSON, also with comments and trailing commas (JSONC). Every
// scalar is an entry whose Path is its object keys and array indexes; an empty
// object or array is an entry with Value "{}" or "[]". A file that is not
// valid JSON yields the entries read before the error.
func parseJSON(data []byte) []Entry {
	clean := stripJSONC(data)
	lines := newLineIndex(clean)
	dec := json.NewDecoder(bytes.NewReader(clean))
	dec.UseNumber()
	w := jsonWalker{data: clean, dec: dec, lines: lines}
	w.value(nil)
	return w.out
}

type jsonWalker struct {
	data  []byte
	dec   *json.Decoder
	lines lineIndex
	out   []Entry
	err   bool
}

// start returns the offset of the next token.
func (w *jsonWalker) start() int {
	i := int(w.dec.InputOffset())
	for i < len(w.data) && bytes.IndexByte([]byte(" \t\r\n:,"), w.data[i]) >= 0 {
		i++
	}
	return i
}

func (w *jsonWalker) emit(path []string, at int, value string) {
	line, col := w.lines.position(at)
	w.out = append(w.out, Entry{Line: line, Column: col, Offset: int64(at), Path: append([]string{}, path...), Value: value})
}

func (w *jsonWalker) value(path []string) {
	if w.err {
		return
	}
	at := w.start()
	tok, err := w.dec.Token()
	if err != nil {
		w.err = true
		return
	}
	switch t := tok.(type) {
	case json.Delim:
		n := 0
		for w.dec.More() && !w.err {
			if t == '{' {
				k, err := w.dec.Token()
				key, ok := k.(string)
				if err != nil || !ok {
					w.err = true
					return
				}
				w.value(append(path, key))
			} else {
				w.value(append(path, strconv.Itoa(n)))
			}
			n++
		}
		if _, err := w.dec.Token(); err != nil {
			w.err = true
			return
		}
		if n == 0 {
			w.emit(path, at, string(t)+map[json.Delim]string{'{': "}", '[': "]"}[t])
		}
	case string:
		w.emit(path, at+1, t)
	case json.Number:
		w.emit(path, at, t.String())
	case bool:
		w.emit(path, at, strconv.FormatBool(t))
	case nil:
		w.emit(path, at, "null")
	}
}

// stripJSONC blanks comments and trailing commas outside strings, keeping
// every byte offset and line in place.
func stripJSONC(data []byte) []byte {
	out := bytes.Clone(bytes.TrimPrefix(data, []byte("\xef\xbb\xbf")))
	pad := len(data) - len(out) // a BOM keeps offsets by staying as blanks
	if pad > 0 {
		out = append(bytes.Repeat([]byte(" "), pad), out...)
	}
	blank := func(i, j int) {
		for ; i < j; i++ {
			if out[i] != '\n' {
				out[i] = ' '
			}
		}
	}
	lastComma := -1
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '"':
			for i++; i < len(out) && out[i] != '"'; i++ {
				if out[i] == '\\' {
					i++
				}
			}
			lastComma = -1
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			j := bytes.IndexByte(out[i:], '\n')
			if j < 0 {
				j = len(out) - i
			}
			blank(i, i+j)
			i += j - 1
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			j := bytes.Index(out[i+2:], []byte("*/"))
			end := len(out)
			if j >= 0 {
				end = i + 2 + j + 2
			}
			blank(i, end)
			i = end - 1
		case c == ',':
			lastComma = i
		case c == '}' || c == ']':
			if lastComma >= 0 {
				out[lastComma] = ' '
			}
			lastComma = -1
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		default:
			lastComma = -1
		}
	}
	return out
}
