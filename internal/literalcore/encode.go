// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

import (
	"encoding/json"
	"fmt"
)

// encoded is the JSON of a value that is no string, boolean or null: one of
// its fields says which kind it is.
type encoded struct {
	Number *string        `json:"num,omitempty"`
	Name   *string        `json:"name,omitempty"`
	Expr   *string        `json:"expr,omitempty"`
	List   *[]encodedItem `json:"list,omitempty"`
	Map    *[]encodedItem `json:"map,omitempty"`
	Call   *string        `json:"call,omitempty"`
	Args   []encodedItem  `json:"args,omitempty"`
	Kwargs []encodedItem  `json:"kwargs,omitempty"`
}

// encodedItem is the JSON of an Entry.
type encodedItem struct {
	Key     string          `json:"k,omitempty"`
	Value   json.RawMessage `json:"v"`
	Line    int             `json:"l,omitempty"`
	Col     int             `json:"c,omitempty"`
	Text    string          `json:"t,omitempty"`
	KeyExpr string          `json:"ke,omitempty"`
	Spread  bool            `json:"s,omitempty"`
}

// Encode is v as JSON that Decode reads back unchanged: a string, a boolean
// and nil as themselves, any other value as an object naming its kind.
func Encode(v any) (json.RawMessage, error) {
	switch x := v.(type) {
	case nil, string, bool:
		return json.Marshal(x)
	case Number:
		s := string(x)
		return json.Marshal(encoded{Number: &s})
	case Name:
		s := string(x)
		return json.Marshal(encoded{Name: &s})
	case Expr:
		s := string(x)
		return json.Marshal(encoded{Expr: &s})
	case List:
		items, err := encodeEntries(x)
		if err != nil {
			return nil, err
		}
		return json.Marshal(encoded{List: &items})
	case Map:
		items, err := encodeEntries(x)
		if err != nil {
			return nil, err
		}
		return json.Marshal(encoded{Map: &items})
	case Call:
		args, err := encodeEntries(x.Args)
		if err != nil {
			return nil, err
		}
		kwargs, err := encodeEntries(x.Kwargs)
		if err != nil {
			return nil, err
		}
		return json.Marshal(encoded{Call: &x.Text, Args: args, Kwargs: kwargs})
	default:
		return nil, fmt.Errorf("literal: no encoding for %T", v)
	}
}

func encodeEntries(entries []Entry) ([]encodedItem, error) {
	out := make([]encodedItem, len(entries))
	for i, e := range entries {
		value, err := Encode(e.Value)
		if err != nil {
			return nil, err
		}
		out[i] = encodedItem{Key: e.Key, Value: value, Line: e.Line, Col: e.Col, Text: e.Text, KeyExpr: e.KeyExpr, Spread: e.Spread}
	}
	return out, nil
}

// Decode reads what Encode wrote.
func Decode(data json.RawMessage) (any, error) {
	var plain any
	if err := json.Unmarshal(data, &plain); err != nil {
		return nil, err
	}
	switch x := plain.(type) {
	case nil, string, bool:
		return x, nil
	case map[string]any:
	default:
		return nil, fmt.Errorf("literal: unexpected %T", plain)
	}
	var e encoded
	if err := json.Unmarshal(data, &e); err != nil {
		return nil, err
	}
	switch {
	case e.Number != nil:
		return Number(*e.Number), nil
	case e.Name != nil:
		return Name(*e.Name), nil
	case e.Expr != nil:
		return Expr(*e.Expr), nil
	case e.List != nil:
		entries, err := decodeEntries(*e.List)
		return List(entries), err
	case e.Map != nil:
		entries, err := decodeEntries(*e.Map)
		return Map(entries), err
	case e.Call != nil:
		args, err := decodeEntries(e.Args)
		if err != nil {
			return nil, err
		}
		kwargs, err := decodeEntries(e.Kwargs)
		return Call{Text: *e.Call, Args: List(args), Kwargs: Map(kwargs)}, err
	}
	return nil, fmt.Errorf("literal: value of no known kind")
}

func decodeEntries(items []encodedItem) ([]Entry, error) {
	out := make([]Entry, len(items))
	for i, item := range items {
		value, err := Decode(item.Value)
		if err != nil {
			return nil, err
		}
		out[i] = Entry{Key: item.Key, Value: value, Line: item.Line, Col: item.Col, Text: item.Text, KeyExpr: item.KeyExpr, Spread: item.Spread}
	}
	return out, nil
}
