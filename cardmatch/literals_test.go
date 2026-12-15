// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch_test

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/cardmatch"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/literal"
)

const cardHeader = "format: scanoss-cards/4\n"

// literalFindings scans src (file name -> text) with cards and returns each finding's Literals by line.
func literalFindings(t *testing.T, ecosystem, lang, cards string, src map[string]string) map[int]map[string]any {
	t.Helper()
	root, rules := t.TempDir(), t.TempDir()
	for name, text := range src {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte(cardHeader+cards), 0o600); err != nil {
		t.Fatal(err)
	}
	parser := callgraph.NewParserForEcosystem(ecosystem, callgraph.WithValueBindings(true))
	graph, err := callgraph.NewBuilderForEcosystem(ecosystem, parser).BuildFromDirectories([]callgraph.PackageDir{{Dir: root}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: ecosystem, ProjectRoot: root}))
	if err != nil {
		t.Fatal(err)
	}
	var frag cardmatch.FragmentJSON
	if err := json.Unmarshal(raw, &frag); err != nil {
		t.Fatal(err)
	}
	assets, err := cardmatch.Load("", rules, "", cardmatch.Options{MetadataKey: "ai", LanguageOf: func(string) string { return lang }})
	if err != nil {
		t.Fatal(err)
	}
	found, _, err := assets.Match(&frag)
	if err != nil {
		t.Fatal(err)
	}
	out := map[int]map[string]any{}
	for _, f := range found {
		out[f.Line] = f.Literals
	}
	return out
}

// A bound list or dict reads as data: written at the call, a module constant passed by name,
// or the last assignment of a local before the call.
func TestLiteralsPython(t *testing.T) {
	cards := `rules:
  ai.t.launch:
    severity: INFO
    message: m
    ai: {type: mcp_server, command: $COMMAND, args: $ARGS}
  ai.t.multi:
    severity: INFO
    message: m
    ai: {type: mcp_server, command: $command}
cards:
- rule: ai.t.launch
  match:
    call: [mcp.StdioServerParameters]
  first_of:
  - args: {command: {bind: COMMAND, string: true}, args: {bind: ARGS}}
  - {}
- rule: ai.t.multi
  match:
    call: [langchain_mcp_adapters.client.MultiServerMCPClient]
  first_of:
  - args: {'0|connections': {bind: SERVERS, regex: '"command":\s*"(?P<command>[^"]*)"'}}
  - args: {'0|connections': {bind: SERVERS}}
`
	src := `from mcp import StdioServerParameters
from langchain_mcp_adapters.client import MultiServerMCPClient

ARGS = ["-y", "pkg@1.0.0"]
SERVERS = {"math": {"command": "python", "args": ARGS}, "web": {"url": "http://localhost:8000/mcp"}}


def literal():
    return StdioServerParameters(command="npx", args=["-y", "a@1.0.0"])


def constant():
    return StdioServerParameters(command="npx", args=ARGS)


def last():
    params = {"command": "uvx", "args": ["old"]}
    params = {"command": "uvx", "args": ["new==1.0"]}
    return MultiServerMCPClient({"s": params})


def multi():
    return MultiServerMCPClient(SERVERS)


def unknown(extra):
    return StdioServerParameters(command="npx", args=extra)
`
	got := literalFindings(t, "python", "python", cards, map[string]string{"app.py": src})
	want := map[int]map[string]any{
		9:  {"ARGS": []any{"-y", "a@1.0.0"}},
		13: {"ARGS": []any{"-y", "pkg@1.0.0"}},
		19: {"SERVERS": map[string]any{"s": map[string]any{"command": "uvx", "args": []any{"new==1.0"}}}},
		23: {"SERVERS": map[string]any{
			"math": map[string]any{"command": "python", "args": []any{"-y", "pkg@1.0.0"}},
			"web":  map[string]any{"url": "http://localhost:8000/mcp"},
		}},
		27: nil,
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("literals = %#v\nwant %#v", got, want)
	}
}

// A metavariable bound to an object or array property reads as data, names resolved.
func TestLiteralsJavaScript(t *testing.T) {
	cards := `rules:
  ai.t.launch:
    severity: INFO
    message: m
    ai: {type: mcp_server, args: $ARGS}
cards:
- rule: ai.t.launch
  site:
    callee: {bind: import, modules: ['@modelcontextprotocol/sdk/client/stdio.js'], path: '(StdioClientTransport).<init>', new: true}
    method: "StdioClientTransport"
    min_arity: 1
    max_arity: null
    taint: false
  first_of:
  - arg_pattern: "{..., args: $ARGS, ...}, ..."
  - arg_pattern: "$OPTS, ..."
`
	src := `import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

const ARGS = ["-y", "pkg@1.0.0"] as const;
const OPTS = { command: "npx", args: ARGS, env: { KEY: process.env.KEY } };

export const a = new StdioClientTransport({ command: "npx", args: ["-y", ` + "`b`" + `] });
export const b = new StdioClientTransport({ command: "npx", args: ARGS });
export const c = new StdioClientTransport(OPTS);
`
	got := literalFindings(t, "node", "javascript", cards, map[string]string{"app.ts": src})
	want := map[int]map[string]any{
		6: {"ARGS": []any{"-y", "b"}},
		7: {"ARGS": []any{"-y", "pkg@1.0.0"}},
		8: {"OPTS": map[string]any{"command": "npx", "args": []any{"-y", "pkg@1.0.0"}, "env": map[string]any{"KEY": literal.Expr("process.env.KEY")}}},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("literals = %#v\nwant %#v", got, want)
	}
}
