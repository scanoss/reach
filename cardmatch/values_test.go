// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch_test

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/cardmatch"
	"github.com/scanoss/reach/fragbuild"
)

// valueFindings scans src (file name -> text) with a v4 card file and
// returns each finding as `rule@line {metadata as JSON}`, sorted.
func valueFindings(t *testing.T, ecosystem, lang, cards string, src map[string]string) []string {
	t.Helper()
	root, rules := t.TempDir(), t.TempDir()
	for name, text := range src {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte("format: scanoss-cards/4\n"+cards), 0o600); err != nil {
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
	assets, err := cardmatch.Load("", rules, "", cardmatch.Options{MetadataKey: "x", LanguageOf: func(string) string { return lang }})
	if err != nil {
		t.Fatal(err)
	}
	found, _, err := assets.Match(&frag)
	if err != nil {
		t.Fatal(err)
	}
	out := make([]string, 0, len(found))
	for _, f := range found {
		meta, err := json.Marshal(f.MetadataFields())
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, fmt.Sprintf("%s@%02d %s", f.RuleID, f.Line, meta))
	}
	slices.Sort(out)
	return out
}

func checkValues(t *testing.T, got []string, want ...string) {
	t.Helper()
	if !slices.Equal(got, want) {
		t.Errorf("findings\n got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}

const acmePyCards = `rules:
  acme.launch:
    severity: INFO
    message: m
    x: {kind: launch, name: $NAME, command: $COMMAND, command_expr: $COMMAND.expr, args: $ARGS, args_expr: $ARGS.expr, label: "run $COMMAND"}
  acme.pool:
    severity: INFO
    message: m
    x: {kind: pool, name: $NAME, command: $COMMAND, url: $URL, url_expr: $URL.expr, first: $FIRST, workers_expr: $WORKERS.expr}
  acme.plain:
    severity: INFO
    message: m
    x: {kind: plain, command: $C}
cards:
- rule: acme.launch
  match: {call: [acme.Worker], args: {command: {bind: C}, args: {bind: A}, name: {bind: N}}}
  let: {COMMAND: C, ARGS: A, NAME: N}
- rule: acme.pool
  match: {call: [acme.Pool], args: {'0|workers': {bind: WORKERS}}}
  each: {in: WORKERS, key: NAME, value: W}
  let: {COMMAND: W.command, URL: [W.url, W.endpoint], FIRST: W.args.0}
- rule: acme.plain
  match: {call: [acme.Plain], args: {command: {bind: C}}}
`

// let reads a bound argument as data: a literal, a module constant, the last
// assignment before the call, a dict unpacked into the call; a value that is
// not a literal gives its text through .expr and no typed field.
func TestLetPython(t *testing.T) {
	src := `import os
from acme import Worker, Plain

ARGS = ["-y", "pkg@1.0.0"]
OPTS = {"command": "run", "args": ["a", 2, True]}
CMD = "tool"


def literal():
    return Worker(command="npx", args=["-y", "a@1.0.0"], name="one")


def constant():
    return Worker(command=CMD, args=ARGS)


def unpacked():
    return Worker(**OPTS)


def last():
    args = ["old"]
    args = ["new", os.environ["X"]]
    return Worker(command="uvx", args=args)


def unknown(cmd, extra):
    return Worker(command=cmd, args=extra)


def plain():
    return Plain(command="npx")
`
	got := valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": src})
	checkValues(t, got,
		`acme.launch@10 {"args":["-y","a@1.0.0"],"command":"npx","kind":"launch","label":"run npx","name":"one"}`,
		`acme.launch@14 {"args":["-y","pkg@1.0.0"],"command":"tool","kind":"launch","label":"run tool"}`,
		`acme.launch@18 {"args":["a",2,true],"command":"run","kind":"launch","label":"run run"}`,
		`acme.launch@24 {"args":["new",{"$expr":"os.environ[\"X\"]"}],"command":"uvx","kind":"launch","label":"run uvx"}`,
		`acme.launch@28 {"args_expr":"extra","command_expr":"cmd","kind":"launch"}`,
		`acme.plain@32 {"command":"npx","kind":"plain"}`,
	)
}

// each reports one finding per entry of a map, at the entry's line, wherever
// the map is written; a value that is no literal map or list reports once.
func TestEachPython(t *testing.T) {
	src := `from acme import Pool

WORKERS = {
    "a": {"command": "python", "args": ["a.py"]},
    "b": {"endpoint": "http://localhost:8000/x"},
}


def inline(url):
    return Pool(
        {
            "one": {"command": "npx", "args": ["-y", "p"]},
            "two": {"url": url},
        }
    )


def constant():
    return Pool(WORKERS)


def listed():
    return Pool(workers=[{"command": "x"}, {"url": "http://h/"}])


def opaque(workers):
    return Pool(workers)


def empty():
    return Pool({})
`
	got := valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": src})
	checkValues(t, got,
		`acme.pool@04 {"command":"python","first":"a.py","kind":"pool","name":"a"}`,
		`acme.pool@05 {"kind":"pool","name":"b","url":"http://localhost:8000/x"}`,
		`acme.pool@12 {"command":"npx","first":"-y","kind":"pool","name":"one"}`,
		`acme.pool@13 {"kind":"pool","name":"two","url_expr":"url"}`,
		`acme.pool@23 {"command":"x","kind":"pool"}`,
		`acme.pool@23 {"kind":"pool","url":"http://h/"}`,
		`acme.pool@27 {"kind":"pool","workers_expr":"workers"}`,
		`acme.pool@31 {"kind":"pool"}`,
	)
}

// The keys work beside a javascript: formula and a site card, first_of
// alternatives included, and an alternative may carry its own.
func TestLetEachJavaScript(t *testing.T) {
	cards := `rules:
  acme.pool:
    severity: INFO
    message: m
    x: {kind: pool, name: $NAME, command: $COMMAND, args: $ARGS, url: $URL, config_expr: $CONFIG.expr}
  acme.launch:
    severity: INFO
    message: m
    x: {kind: launch, command: $COMMAND, args: $ARGS, opts_expr: $OPTS.expr}
cards:
- rule: acme.pool
  javascript:
    patterns:
    - pattern-inside: |
        import { Pool } from 'acme'
        ...
    - pattern: new Pool($CONFIG, ...)
  each: {in: [CONFIG.workers, CONFIG], key: NAME, value: W}
  let: {COMMAND: W.command, ARGS: W.args, URL: W.url}
- rule: acme.launch
  site:
    callee: {bind: import, modules: ['acme'], path: '(Worker).<init>', new: true}
    method: "Worker"
    min_arity: 1
    max_arity: null
    taint: false
  first_of:
  - arg_pattern: "$OPTS, ..."
    let: {COMMAND: OPTS.command, ARGS: OPTS.args}
`
	src := `import { Pool, Worker } from "acme";

const ARGS = ["-y", "pkg@1.0.0"] as const;
const WORKERS = {
  math: { command: "npx", args: ARGS },
  web: { url: new URL("https://h.acme.com/x") },
};

export const a = new Pool({
  workers: {
    fs: { command: "uvx", args: ["g==0.6.2"] },
    far: { url: process.env.FAR },
  },
});
export const b = new Pool(WORKERS);
export const c = new Pool(load());
export const d = new Worker({ command: "npx", args: ["-y", ` + "`b`" + `] });
export const e = new Worker(opts);
`
	got := valueFindings(t, "node", "javascript", cards, map[string]string{"app.ts": src})
	checkValues(t, got,
		`acme.launch@17 {"args":["-y","b"],"command":"npx","kind":"launch"}`,
		`acme.launch@18 {"kind":"launch","opts_expr":"opts"}`,
		`acme.pool@05 {"args":["-y","pkg@1.0.0"],"command":"npx","kind":"pool","name":"math"}`,
		`acme.pool@06 {"kind":"pool","name":"web","url":"https://h.acme.com/x"}`,
		`acme.pool@11 {"args":["g==0.6.2"],"command":"uvx","kind":"pool","name":"fs"}`,
		`acme.pool@12 {"kind":"pool","name":"far"}`,
		`acme.pool@16 {"config_expr":"load()","kind":"pool"}`,
	)
}

// A card with a key the reader does not know is refused, and skipped under
// SkipBadCards with the rest of the ruleset loaded; let and each are checked
// at load.
func TestLetEachLoad(t *testing.T) {
	for _, tc := range []struct{ card, want string }{
		{"  match: {call: [acme.Pool]}\n  let: {A: 'B C'}\n", "let A: 'B C' is not a path"},
		{"  match: {call: [acme.Pool]}\n  let: {'a-b': X}\n", "let 'a-b' is not a variable name"},
		{"  match: {call: [acme.Pool]}\n  each: {in: X, item: V}\n", "unknown keys in each ['item']"},
		{"  match: {call: [acme.Pool]}\n  each: {key: K}\n", "each.in: None is not a path"},
		{"  match: {call: [acme.Pool]}\n  every: {in: X}\n", "unknown keys ['every']"},
	} {
		rules := t.TempDir()
		file := "format: scanoss-cards/4\nrules:\n  acme.pool:\n    severity: INFO\n    message: m\n    x: {kind: pool}\n  acme.ok:\n    severity: INFO\n    message: m\n    x: {kind: ok}\n" +
			"cards:\n- rule: acme.pool\n" + tc.card + "- rule: acme.ok\n  match: {call: [acme.Ok]}\n"
		if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte(file), 0o600); err != nil {
			t.Fatal(err)
		}
		opts := cardmatch.Options{MetadataKey: "x", LanguageOf: func(string) string { return "python" }}
		if _, err := cardmatch.Load("", rules, "", opts); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("Load(%q) = %v, want %q", tc.card, err, tc.want)
		}
		opts.SkipBadCards = true
		a, err := cardmatch.Load("", rules, "", opts)
		if err != nil {
			t.Fatalf("Load(%q) under SkipBadCards: %v", tc.card, err)
		}
		if sk := a.Skipped(); len(sk) != 1 || sk[0].Rule != "acme.pool" || !strings.Contains(sk[0].Reason, tc.want) {
			t.Errorf("Skipped(%q) = %+v, want acme.pool for %q", tc.card, sk, tc.want)
		}
	}
}
