// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/scanoss/reach/literal"
)

func forEachOf(t *testing.T, text string) *forEach {
	t.Helper()
	f, err := parseForEach(cardOf(t, text))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestParseForEachErrors(t *testing.T) {
	for _, tc := range []struct{ form, want string }{
		{"{in: X, item: V}", "unknown keys in for_each ['item']"},
		{"{key: K}", "for_each.in: None is not a path"},
		{"{in: X, key: '1K'}", "for_each.key '1K' is not a variable name"},
		{"{in: X, value: [V]}", "for_each.value ['V'] is not a variable name"},
	} {
		if _, err := parseForEach(cardOf(t, tc.form)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.form, err, tc.want)
		}
	}
	if _, err := parseForEach("X"); err == nil || !strings.Contains(err.Error(), "for_each is not a mapping") {
		t.Errorf("a scalar: error = %v", err)
	}
}

// elementsText is elements as `key#index@line:col=value`, the key and the
// position left out when the element has none; "unreadable" when not ok.
func elementsText(list []element, ok bool) []string {
	if !ok {
		return []string{"unreadable"}
	}
	out := make([]string, 0, len(list))
	for _, el := range list {
		text := fmt.Sprint(el.value)
		if el.entry != nil {
			text = fmt.Sprintf("%s#%d@%d:%d=%s", el.entry.Key, el.entry.Index, el.line, el.col, text)
		}
		if el.key != nil {
			text += fmt.Sprintf(" key(literal=%v)", el.key.literal)
		}
		out = append(out, text)
	}
	return out
}

func TestForEachElements(t *testing.T) {
	keyed, unkeyed := forEachOf(t, "{in: [C.workers, C], key: K, value: V}"), forEachOf(t, "{in: C, value: V}")
	large := make(literal.List, maxForEachEntries+1)
	for _, tc := range []struct {
		name string
		f    *forEach
		in   any
		want []string
	}{
		{"a map's entries", keyed, literal.Map{{Key: "a", Value: "1", Line: 2, Col: 3}, {Key: "b", Value: "2", Line: 3}},
			[]string{"a#0@2:3=1 key(literal=true)", "b#1@3:0=2 key(literal=true)"}},
		{"the first path that exists", keyed, literal.Map{{Key: "workers", Value: literal.Map{{Key: "a", Value: "1"}}}},
			[]string{"a#0@0:0=1 key(literal=true)"}},
		{"a computed key and a spread", keyed, literal.Map{{KeyExpr: "[k]", Value: "1"}, {Spread: true, Value: literal.Expr("rest")}},
			[]string{"[k]#0@0:0=1 key(literal=false)", "#1@0:0=rest"}},
		{"a list's elements have no key", keyed, literal.List{{Value: "x", Line: 4, Col: 2}}, []string{"#0@4:2=x"}},
		{"an empty map", keyed, literal.Map{}, []string{}},
		{"an expression where a key is asked for", keyed, literal.Expr("load()"), []string{"unreadable"}},
		{"a string where a key is asked for", keyed, "text", []string{"unreadable"}},
		{"more entries than the cap", keyed, large, []string{"unreadable"}},
		{"without a key, a list's elements", unkeyed, literal.List{{Value: "x"}, {Value: "y"}}, []string{"#0@0:0=x", "#1@0:0=y"}},
		{"without a key, a map is the one element", unkeyed, literal.Map{{Key: "a", Value: "1"}}, []string{"[{a 1 0 0   false}]"}},
		{"without a key, a string is the one element", unkeyed, "text", []string{"text"}},
		{"without a key, an expression is the one element", unkeyed, literal.Expr("load()"), []string{"load()"}},
	} {
		got := elementsText(tc.f.elements(cells{"C": cellOf(tc.in)}))
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s:\n got  %q\n want %q", tc.name, got, tc.want)
		}
	}
	if got := elementsText(keyed.elements(cells{})); !slices.Equal(got, []string{"unreadable"}) {
		t.Errorf("no value: %q", got)
	}
}

func TestForEachVariables(t *testing.T) {
	key := cell{value: "a", literal: true}
	for _, tc := range []struct {
		form string
		el   element
		want map[string]cell
	}{
		{"{in: C, key: K, value: V}", element{value: "1", key: &key}, map[string]cell{"K": key, "V": cellOf("1")}},
		{"{in: C, key: K, value: V}", element{value: literal.Expr("rest")}, map[string]cell{"V": cellOf(literal.Expr("rest"))}},
		{"{in: C, key: K}", element{value: "1", key: &key}, map[string]cell{"K": key}},
		{"{in: C}", element{value: "1", key: &key}, map[string]cell{}},
	} {
		if got := forEachOf(t, tc.form).variables(tc.el); !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: variables = %#v, want %#v", tc.form, got, tc.want)
		}
	}
}

// Each row reads its own entry, and no row writes into the variables of the call.
func TestValueRows(t *testing.T) {
	spec, err := loadValueSpec(cardOf(t, "{for_each: {in: C, key: NAME, value: W}, extract: {COMMAND: W.command}}"))
	if err != nil {
		t.Fatal(err)
	}
	call := cells{"C": cellOf(literal.Map{
		{Key: "a", Value: literal.Map{{Key: "command", Value: "npx"}}, Line: 2, Col: 5},
		{Key: "b", Value: literal.Map{}, Line: 3, Col: 5},
	})}
	var got []string
	for _, row := range spec.rows(call) {
		name, _ := row.vars.lookup("NAME")
		command, has := row.vars.lookup("COMMAND")
		f := &Finding{Line: 1}
		row.report(f)
		got = append(got, fmt.Sprintf("%v %v/%v at %d:%d entry %+v", name.value, command.value, has, f.Line, f.Col, *f.ForEach))
	}
	want := []string{"a npx/true at 2:5 entry {Key:a Index:0}", "b <nil>/false at 3:5 entry {Key:b Index:1}"}
	if !slices.Equal(got, want) {
		t.Errorf("rows:\n got  %q\n want %q", got, want)
	}
	if len(call) != 1 {
		t.Errorf("rows wrote into the variables of the call: %v", call)
	}
	// A container that cannot be read gives one row that reads no entry.
	rows := spec.rows(cells{"C": cellOf(literal.Expr("load()"))})
	if len(rows) != 1 || rows[0].element != nil {
		t.Errorf("unreadable container: %d rows", len(rows))
	}
}
