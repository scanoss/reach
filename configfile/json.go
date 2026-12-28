// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
)

// parseJSON reads JSON, also with comments and trailing commas (JSONC). Every
// value is an entry whose Path is its object keys and array indexes, objects
// and arrays included, before what they hold. Anything but one whole JSON
// value is an error.
func parseJSON(data []byte) ([]Entry, error) {
	clean, err := stripJSONC(data)
	if err != nil {
		return nil, err
	}
	if len(bytes.TrimSpace(clean)) == 0 {
		return nil, nil // empty or only comments: nothing set, not broken
	}
	dec := json.NewDecoder(bytes.NewReader(clean))
	dec.UseNumber()
	w := jsonWalker{data: clean, dec: dec, lines: newLineIndex(clean)}
	if err := w.value(nil, -1); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("data after the JSON value")
	}
	return w.out, nil
}

// maxNesting bounds how deep a value or block may sit: no configuration
// nests this far, and each entry copies its whole path.
const maxNesting = 64

// maxEntries bounds the entries of one file, so a hostile file cannot make
// the copied paths outgrow memory; no configuration comes near it.
const maxEntries = 50000

var errTooManyEntries = errors.New("too many entries")

type jsonWalker struct {
	data  []byte
	dec   *json.Decoder
	lines lineIndex
	out   []Entry
}

// start returns the offset of the next token.
func (w *jsonWalker) start() int {
	i := int(w.dec.InputOffset())
	for i < len(w.data) && bytes.IndexByte([]byte(" \t\r\n:,"), w.data[i]) >= 0 {
		i++
	}
	return i
}

func (w *jsonWalker) emit(path []string, keyAt, at int, valueType, value string) {
	e := Entry{Offset: int64(at), Path: append([]string{}, path...), ValueType: valueType, Value: value}
	e.Line, e.Column = w.lines.position(at)
	if keyAt >= 0 {
		e.KeyLine, e.KeyColumn = w.lines.position(keyAt)
	}
	w.out = append(w.out, e)
}

// value reads one value at path; keyAt is the offset of its key, -1 when it
// has none (the root, an array element).
func (w *jsonWalker) value(path []string, keyAt int) error {
	if len(w.out) >= maxEntries {
		return errTooManyEntries
	}
	at := w.start()
	tok, err := w.dec.Token()
	if err != nil {
		return err
	}
	switch t := tok.(type) {
	case json.Delim:
		if len(path) >= maxNesting {
			return errors.New("json: nested too deep")
		}
		if t == '{' {
			w.emit(path, keyAt, at, ValueTypeObject, "")
		} else {
			w.emit(path, keyAt, at, ValueTypeArray, "")
		}
		for n := 0; w.dec.More(); n++ {
			if t == '{' {
				k := w.start()
				tok, err := w.dec.Token()
				if err != nil {
					return err
				}
				key, _ := tok.(string)
				if err := w.value(append(path, key), k); err != nil {
					return err
				}
			} else if err := w.value(append(path, strconv.Itoa(n)), -1); err != nil {
				return err
			}
		}
		_, err := w.dec.Token()
		return err
	case string:
		w.emit(path, keyAt, at+1, ValueTypeString, t)
	case json.Number:
		w.emit(path, keyAt, at, ValueTypeNumber, t.String())
	case bool:
		w.emit(path, keyAt, at, ValueTypeBool, strconv.FormatBool(t))
	case nil:
		w.emit(path, keyAt, at, ValueTypeNull, "null")
	}
	return nil
}

// stripJSONC blanks comments and trailing commas outside strings, keeping
// every byte offset and line in place. A comma right after an opening bracket
// or another comma is left for the decoder to refuse.
func stripJSONC(data []byte) ([]byte, error) {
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
	prev := byte(0) // last byte outside strings, comments and blanks
	for i := 0; i < len(out); i++ {
		switch c := out[i]; {
		case c == '"':
			for i++; i < len(out) && out[i] != '"'; i++ {
				if out[i] == '\\' {
					i++
				}
			}
			lastComma, prev = -1, '"'
		case c == '/' && i+1 < len(out) && out[i+1] == '/':
			j := bytes.IndexByte(out[i:], '\n')
			if j < 0 {
				j = len(out) - i
			}
			blank(i, i+j)
			i += j - 1
		case c == '/' && i+1 < len(out) && out[i+1] == '*':
			j := bytes.Index(out[i+2:], []byte("*/"))
			if j < 0 {
				return nil, errors.New("json: unterminated comment")
			}
			end := i + 2 + j + 2
			blank(i, end)
			i = end - 1
		case c == ',':
			if prev != '[' && prev != '{' && prev != ',' {
				lastComma = i
			}
			prev = c
		case c == '}' || c == ']':
			if lastComma >= 0 {
				out[lastComma] = ' '
			}
			lastComma, prev = -1, c
		case c == ' ' || c == '\t' || c == '\r' || c == '\n':
		default:
			lastComma, prev = -1, c
		}
	}
	return out, nil
}
