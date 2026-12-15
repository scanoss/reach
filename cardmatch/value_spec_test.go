// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"
	"testing"

	"github.com/scanoss/reach/literal"
)

// cardOf parses one card written as YAML.
func cardOf(t *testing.T, text string) *OMap {
	t.Helper()
	v, err := parseYAML([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	card, ok := v.(*OMap)
	if !ok {
		t.Fatalf("%q is not a mapping", text)
	}
	return card
}

func TestLoadValueSpec(t *testing.T) {
	spec, err := loadValueSpec(cardOf(t, "{rule: r, match: {call: [acme.Run], args: {0: {bind: A}}}}"))
	if spec != nil || err != nil {
		t.Fatalf("a card without the keys: spec %v, error %v", spec, err)
	}
	spec, err = loadValueSpec(cardOf(t, "{rule: r, match: {call: [acme.Run], args: {0: {bind: A}}}, extract: {HOST: [A.host, A.0], PORT: A.port}}"))
	if err != nil {
		t.Fatal(err)
	}
	if len(spec.extract) != 2 || spec.extract[0].name != "HOST" || len(spec.extract[0].paths) != 2 || !spec.names["PORT"] {
		t.Errorf("spec = %+v", spec)
	}
}

func TestLoadValueSpecErrors(t *testing.T) {
	for _, tc := range []struct{ card, want string }{
		{"{extract: [A]}", "extract is not a mapping"},
		{"{extract: {'1X': A}}", "extract '1X' is not a variable name"},
		{"{extract: {X: 'A b'}}", "extract X: 'A b' is not a path"},
		{"{match: {args: {0: {bind: A}}}, extract: {A: A.host}}", "A names a variable the card already binds"},
		{"{match: {args: {0: {bind: $A}}}, extract: {A: B}}", "A names a variable the card already binds"},
		{"{site: {callee_regex: '^(?P<HOST>.*)$'}, extract: {HOST: A}}", "HOST names a variable the card already binds"},
		{"{site: {arg_pattern: 'run($URL)'}, extract: {URL: A}}", "URL names a variable the card already binds"},
	} {
		if _, err := loadValueSpec(cardOf(t, tc.card)); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: error = %v, want %q", tc.card, err, tc.want)
		}
	}
	// A site's callee names no variable, and the metadata is not a pattern.
	for _, card := range []string{"{site: {callee: URL}, extract: {URL: A}}", "{metadata: {url: $URL}, extract: {URL: A}}"} {
		if _, err := loadValueSpec(cardOf(t, card)); err != nil {
			t.Errorf("%s: %v", card, err)
		}
	}
}

func TestEvaluateExtract(t *testing.T) {
	spec, err := loadValueSpec(cardOf(t, "{extract: {W: A.worker, COMMAND: W.command, URL: [W.url, A.url], NONE: W.nope}}"))
	if err != nil {
		t.Fatal(err)
	}
	call := cells{"A": cellOf(literal.Map{
		{Key: "worker", Value: literal.Map{{Key: "command", Value: "npx"}}},
		{Key: "url", Value: literal.Name("base")},
	})}
	vars := spec.evaluate(map[string]cell{"NONE": cellOf("set before"), "LOCAL": cellOf("kept")}, call)
	for name, want := range map[string]any{"COMMAND": "npx", "URL": literal.Expr("base"), "LOCAL": "kept", "NONE": nil} {
		got, ok := vars.lookup(name)
		var value any
		switch {
		case !ok:
		case got.literal:
			value = got.value
		default:
			value = literal.Expr(got.source)
		}
		if value != want {
			t.Errorf("%s = %#v, want %#v", name, value, want)
		}
	}
	if _, ok := call["COMMAND"]; ok {
		t.Error("evaluate wrote into the variables of the call")
	}
}
