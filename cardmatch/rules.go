// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"fmt"
)

// RuleRecord is a rules entry of a v3 card file as written, for a domain that
// keeps data on its rules the matcher does not read (a vulnerability rule's
// affected ranges, targets and conditions): the entry's own keys, its
// metadata block and the values of Options.ExtraRuleKeys, as plain values
// (string, bool, int64, float64, map[string]any, []any, nil) a domain can
// encode to JSON and decode into its own types.
type RuleRecord struct {
	ID string
	// File is the card file's path relative to the cards directory.
	File     string
	Severity string
	Message  string
	PURL     string
	// Pending is the entry's pending text: the rule has no card yet.
	Pending string
	// Metadata is the entry's Options.MetadataKey block; empty when absent.
	Metadata map[string]any
	// Extra holds the Options.ExtraRuleKeys the entry sets.
	Extra map[string]any
}

// Rules returns the rules entries of the v3 card files Load read, in file
// order. It is empty for rules loaded from YAML rule files.
func (a *Assets) Rules() []RuleRecord {
	return a.cards.Rules
}

// ruleRecord reads rules entry r, whose keys were checked against the
// settings' rule keys.
func (s *settings) ruleRecord(id, rel string, r *OMap) RuleRecord {
	rec := RuleRecord{
		ID: id, File: rel,
		Severity: plainString(r.GetOr("severity")), Message: plainString(r.GetOr("message")),
		PURL: plainString(r.GetOr("purl")), Pending: plainString(r.GetOr("pending")),
		Metadata: map[string]any{}, Extra: map[string]any{},
	}
	if m, ok := plainValue(r.GetOr(s.metaKey)).(map[string]any); ok {
		rec.Metadata = m
	}
	for i, k := range r.Keys {
		name, ok := k.(string)
		if !ok || !s.extraKeys[name] {
			continue
		}
		rec.Extra[name] = plainValue(r.Vals[i])
	}
	return rec
}

func plainString(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return pyStr(v)
}

// plainValue converts a loaded YAML value to plain Go values: mappings become
// map[string]any (a non-string key in its string form), sequences []any.
func plainValue(v any) any {
	switch x := v.(type) {
	case *OMap:
		out := make(map[string]any, len(x.Keys))
		for i, k := range x.Keys {
			name, ok := k.(string)
			if !ok {
				name = fmt.Sprint(plainValue(k))
			}
			out[name] = plainValue(x.Vals[i])
		}
		return out
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = plainValue(e)
		}
		return out
	case jsonNumber:
		return json.Number(x)
	}
	return v
}
