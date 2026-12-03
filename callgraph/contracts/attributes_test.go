// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package contracts

import (
	"strings"
	"testing"
)

const attributesKB = `schema_version: "2"
ecosystem: python
library: {name: acme, coordinates: [acme], version_range: ">=1.0"}
contracts:
  - {method: acme.Client.<init>, arity: 0, return: {type: acme.Client, confidence: high}}
attributes:
  - {name: acme.Client.chat, type: acme.chat.Chat}
hierarchy:
  acme.AsyncClient: [acme.Client]
  acme.Client: [builtins.object]
  builtins.object: []
`

// An attribute is typed on its class and on the classes that inherit it.
func TestAttributeType(t *testing.T) {
	kb, err := Load([]byte(attributesKB))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ class, attr, want string }{
		{"acme.Client", "chat", "acme.chat.Chat"},
		{"acme.AsyncClient", "chat", "acme.chat.Chat"},
		{"acme.Client", "files", ""},
		{"acme.Other", "chat", ""},
	} {
		if got := kb.AttributeType(c.class, c.attr); got != c.want {
			t.Errorf("AttributeType(%s, %s) = %q, want %q", c.class, c.attr, got, c.want)
		}
	}
	var nilKB *KnowledgeBase
	if got := nilKB.AttributeType("acme.Client", "chat"); got != "" {
		t.Errorf("nil KB typed an attribute: %q", got)
	}
}

func TestAttributesRejected(t *testing.T) {
	for name, entry := range map[string]string{
		"no class":  "  - {name: chat, type: acme.chat.Chat}",
		"no type":   "  - {name: acme.Client.chat}",
		"duplicate": "  - {name: acme.Client.chat, type: acme.chat.Chat}\n  - {name: acme.Client.chat, type: acme.Other}",
	} {
		src := strings.Replace(attributesKB, "  - {name: acme.Client.chat, type: acme.chat.Chat}", entry, 1)
		if _, err := Load([]byte(src)); err == nil {
			t.Errorf("%s: Load accepted %q", name, entry)
		}
	}
}

// Two libraries that give one attribute different types do not merge; equal ones do.
func TestMergeAttributes(t *testing.T) {
	a, err := Load([]byte(attributesKB))
	if err != nil {
		t.Fatal(err)
	}
	same, err := Load([]byte(strings.Replace(attributesKB, "name: acme,", "name: acme-extra,", 1)))
	if err != nil {
		t.Fatal(err)
	}
	merged, err := Merge(a, same)
	if err != nil {
		t.Fatalf("equal attributes: %v", err)
	}
	if got := merged.AttributeType("acme.Client", "chat"); got != "acme.chat.Chat" {
		t.Errorf("merged AttributeType = %q", got)
	}
	other, err := Load([]byte(strings.Replace(strings.Replace(attributesKB, "name: acme,", "name: acme-fork,", 1), "type: acme.chat.Chat", "type: acme.chat.Other", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Merge(a, other); err == nil {
		t.Error("conflicting attributes merged")
	}
}
