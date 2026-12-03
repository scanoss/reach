// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"testing"
	"testing/fstest"

	"github.com/scanoss/reach/callgraph/contracts"
)

// An invented client library: Client() builds a client whose chat attribute
// holds a Chat, which sends. No real library is named.
const pythonAttributeKB = `schema_version: "2"
ecosystem: python
library: {name: acme, coordinates: [acme], version_range: ">=1.0"}
contracts:
  - {method: acme.Client.<init>, arity: 0, return: {type: acme.Client, confidence: high}}
attributes:
  - {name: acme.Client.chat, type: acme.chat.Chat}
hierarchy:
  acme.Client: [builtins.object]
  acme.chat.Chat: [builtins.object]
  builtins.object: []
`

const pythonAttributeSrc = `from acme import Client

CLIENT = Client()
REBOUND = Client()
REBOUND = Client()


class Store:
    def put(self, k):
        return k


STORE = Store()


def module_object(m):
    return CLIENT.chat.send(m)


def module_method(m):
    return STORE.put(m)


def local(m):
    c = Client()
    return c.chat.send(m)


class Bot:
    def __init__(self):
        self.c = Client()

    def run(self, m):
        return self.c.chat.send(m)


def parameter(CLIENT, m):
    return CLIENT.chat.send(m)


def rebinds(m):
    CLIENT = make()
    return CLIENT.chat.send(m)


def bound_twice(m):
    return REBOUND.chat.send(m)


def unknown_attribute(m):
    return CLIENT.files.send(m)


def inline(m):
    return Client().chat.send(m)


def make():
    return None
`

// withPythonKB installs kb as the contracts source for one test and puts back
// the package's knowledge base after it. It must not run in parallel.
func withPythonKB(t *testing.T, kb string) {
	t.Helper()
	if kb == "" {
		contracts.SetSource(nil)
	} else {
		contracts.SetSource(fstest.MapFS{"python/acme.yaml": &fstest.MapFile{Data: []byte(kb)}})
	}
	t.Cleanup(func() {
		if contractsDir != "" {
			contracts.SetSource(os.DirFS(contractsDir))
		} else {
			contracts.SetSource(nil)
		}
	})
}

// A call through an attribute path is typed from the receiver's root (a local,
// self's field, a module-level object) and the knowledge base's attributes.
// A root the function binds itself, a module name bound twice, and an
// attribute no contract declares stay untyped.
func TestBuilder_PythonAttributeReceivers(t *testing.T) {
	withPythonKB(t, pythonAttributeKB)
	graph := buildTypedPythonProject(t, map[string]string{"app/__init__.py": "", "app/m.py": pythonAttributeSrc})
	const send = "acme.chat.(Chat).send"
	for _, c := range []struct{ caller, raw, want string }{
		{"probe.app.m.module_object", "CLIENT.chat.send", send},
		{"probe.app.m.module_method", "STORE.put", "probe.app.m.(Store).put"},
		{"probe.app.m.local", "c.chat.send", send},
		{"probe.app.m.(Bot).run", "self.c.chat.send", send},
		{"probe.app.m.parameter", "CLIENT.chat.send", ""},
		{"probe.app.m.rebinds", "CLIENT.chat.send", ""},
		{"probe.app.m.bound_twice", "REBOUND.chat.send", ""},
		{"probe.app.m.unknown_attribute", "CLIENT.files.send", ""},
		{"probe.app.m.inline", "Client().chat.send", send},
	} {
		got, untyped := pythonCallee(t, graph, c.caller, c.raw, "m")
		switch {
		case c.want == "" && !untyped:
			t.Errorf("%s: %s typed as %s, want untyped", c.caller, c.raw, got)
		case c.want != "" && got != c.want:
			t.Errorf("%s: %s = %s, want %s", c.caller, c.raw, got, c.want)
		}
	}
}

// Without attributes in the knowledge base, an attribute path is typed only by
// the project's own field writes: the library client's calls stay untyped.
func TestBuilder_PythonAttributeReceiversNeedAttributes(t *testing.T) {
	withPythonKB(t, "")
	graph := buildTypedPythonProject(t, map[string]string{"app/__init__.py": "", "app/m.py": pythonAttributeSrc})
	for _, c := range []struct{ caller, raw string }{
		{"probe.app.m.module_object", "CLIENT.chat.send"},
		{"probe.app.m.local", "c.chat.send"},
		{"probe.app.m.(Bot).run", "self.c.chat.send"},
	} {
		if got, untyped := pythonCallee(t, graph, c.caller, c.raw, "m"); !untyped {
			t.Errorf("%s: %s typed as %s with no attributes", c.caller, c.raw, got)
		}
	}
	if got, _ := pythonCallee(t, graph, "probe.app.m.module_method", "STORE.put", "m"); got != "probe.app.m.(Store).put" {
		t.Errorf("STORE.put = %s, want the project class's method", got)
	}
}
