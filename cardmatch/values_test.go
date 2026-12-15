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
  acme.plain:
    severity: INFO
    message: m
    x: {kind: plain, command: $C}
cards:
- rule: acme.launch
  match: {call: [acme.Worker], args: {command: {bind: C}, args: {bind: A}, name: {bind: N}}}
  extract: {COMMAND: C, ARGS: A, NAME: N}
- rule: acme.plain
  match: {call: [acme.Plain], args: {command: {bind: C}}}
`

// extract reads a bound argument as data: a literal, a module constant, the last
// assignment before the call, a dict unpacked into the call; a value that is
// not a literal gives its text through .expr and no typed field.
func TestExtractPython(t *testing.T) {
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

// A name resolves to the literal it was assigned only when nothing else can
// have written it before the call.
func TestExtractStaleValuesPython(t *testing.T) {
	src := `from acme import Worker

SHARED = ["shared"]
GROWN = ["grown"]
GROWN.append("more")
TWICE = ["one"]
TWICE = ["two"]
SWAPPED = ["swapped"]


def swap():
    global SWAPPED
    SWAPPED = ["other"]


def reassigned():
    cfg = ["a"]
    cfg = load()
    return Worker(command="x", args=cfg)


def branch(flag):
    cfg = ["a"]
    if flag:
        cfg = ["b"]
    return Worker(command="x", args=cfg)


def same_branch(flag):
    if flag:
        cfg = ["b"]
        return Worker(command="x", args=cfg)


def item():
    cfg = ["a"]
    cfg[0] = "z"
    return Worker(command="x", args=cfg)


def grown():
    cfg = []
    cfg.append("late")
    return Worker(command="x", args=cfg)


def parameter(SHARED):
    return Worker(command="x", args=SHARED)


def shared():
    return Worker(command="x", args=SHARED)


def module_grown():
    return Worker(command="x", args=GROWN)


def module_twice():
    return Worker(command="x", args=TWICE)


def module_swapped():
    return Worker(command="x", args=SWAPPED)


def closure():
    cfg = ["a"]
    cfg = ["b"]

    def inner():
        return Worker(command="x", args=cfg)

    return inner


def looped(items):
    cfg = ["a"]
    for item in items:
        Worker(command="x", args=cfg)
        cfg = ["b"]


def loop_variable(items):
    for SHARED in items:
        Worker(command="x", args=SHARED)


def augmented():
    cfg = ["a"]
    cfg += ["b"]
    return Worker(command="x", args=cfg)
`
	got := valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": src})
	checkValues(t, got,
		`acme.launch@19 {"args_expr":"cfg","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@26 {"args_expr":"cfg","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@32 {"args":["b"],"command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@38 {"args_expr":"cfg","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@44 {"args_expr":"cfg","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@48 {"args_expr":"SHARED","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@52 {"args":["shared"],"command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@56 {"args_expr":"GROWN","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@60 {"args_expr":"TWICE","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@64 {"args_expr":"SWAPPED","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@72 {"args_expr":"cfg","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@80 {"args_expr":"cfg","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@86 {"args_expr":"SHARED","command":"x","kind":"launch","label":"run x"}`,
		`acme.launch@92 {"args_expr":"cfg","command":"x","kind":"launch","label":"run x"}`,
	)
}

const acmeJSCards = `rules:
  acme.launch:
    severity: INFO
    message: m
    x: {kind: launch, command: $COMMAND, args: $ARGS, args_expr: $ARGS.expr, opts_expr: $OPTS.expr}
cards:
- rule: acme.launch
  site:
    callee: {bind: import, modules: ['acme'], path: '(Worker).<init>', new: true}
    method: "Worker"
    min_arity: 1
    max_arity: null
    taint: false
  extract: {COMMAND: OPTS.command, ARGS: OPTS.args}
  first_of:
  - arg_pattern: "$OPTS, ..."
`

// The keys work beside a javascript: formula and a site card, first_of
// included. A path steps into a call's arguments, and a path that exists
// wins even when it is no literal.
func TestExtractJavaScript(t *testing.T) {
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
export const f = new Pool({ workers: load() });
export const g = new Pool({});
`
	got := valueFindings(t, "node", "javascript", acmeJSCards, map[string]string{"app.ts": src})
	checkValues(t, got,
		`acme.launch@17 {"args":["-y","b"],"command":"npx","kind":"launch"}`,
		`acme.launch@18 {"kind":"launch","opts_expr":"opts"}`,
	)
}

// A name JavaScript code writes again, a parameter of the same name, a
// spread and a computed key are never read as the literal first assigned.
func TestStaleAndOpenJavaScript(t *testing.T) {
	src := `import { Pool, Worker } from "acme";

const BASE = { math: { command: "npx" } };
const grown = ["a"];
grown.push("b");
let swapped = ["a"];
swapped = load();

export const a = new Worker({ command: "x", args: grown });
export const b = new Worker({ command: "x", args: swapped });
export function c(BASE) {
  return new Pool(BASE);
}
export const d = new Pool({ ...BASE, web: { url: "https://h.acme.com/x" } });
export const e = new Pool({ ...more, web: { url: "https://h.acme.com/x" } });
export const f = new Pool({ [name]: { command: "y" } });
export const g = new Worker({ command: "x", args: [...rest, "tail"] });
export const h = new Worker({ ...defaults, command: "x" });
export const i = new Worker({ command: "x", ...overrides });
`
	got := valueFindings(t, "node", "javascript", acmeJSCards, map[string]string{"app.ts": src})
	checkValues(t, got,
		`acme.launch@09 {"args_expr":"grown","command":"x","kind":"launch"}`,
		`acme.launch@10 {"args_expr":"swapped","command":"x","kind":"launch"}`,
		`acme.launch@17 {"args":[{"$expr":"rest"},"tail"],"command":"x","kind":"launch"}`,
		`acme.launch@18 {"args_expr":"defaults","command":"x","kind":"launch"}`,
		`acme.launch@19 {"args_expr":"overrides","kind":"launch"}`,
	)
}

// A card with a key the reader does not know is refused, and skipped under
// SkipBadCards with the rest of the ruleset loaded; extract is checked
// at load, where a variable may not reuse a name the card binds and a
// first_of alternative may hold neither key.
func TestValueKeysLoad(t *testing.T) {
	for _, tc := range []struct{ card, want string }{
		{"  match: {call: [acme.Pool]}\n  extract: {A: 'B C'}\n", "extract A: 'B C' is not a path"},
		{"  match: {call: [acme.Pool]}\n  extract: {'a-b': X}\n", "extract 'a-b' is not a variable name"},
		{"  match: {call: [acme.Pool]}\n  extract: {A: {var: X, kind: map}}\n", "extract A: unknown keys ['kind']"},
		{"  match: {call: [acme.Pool]}\n  extract: {A: {var: X, regex: '('}}\n", "extract A: regex '(' does not compile"},
		{"  match: {call: [acme.Pool]}\n  every: {in: X}\n", "unknown keys ['every']"},
		{"  match: {call: [acme.Pool], args: {0: {bind: X}}}\n  extract: {X: X.a}\n", "X names a variable the card already binds"},
		{"  match: {call: [acme.Pool]}\n  first_of:\n  - args: {0: {bind: X}}\n    extract: {A: X}\n", "first_of alternative 0: extract belongs at the top of the card"},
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

// The keys are format-independent: a scanoss-cards/3 file takes them too.
func TestExtractInFormat3(t *testing.T) {
	rules := t.TempDir()
	file := "format: scanoss-cards/3\nrules:\n  acme.pool:\n    severity: INFO\n    message: m\n    x: {kind: pool, n: $N}\ncards:\n- rule: acme.pool\n  match: {call: [acme.Pool], args: {0: {bind: X}}}\n  extract: {N: X.n}\n"
	if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := cardmatch.Load("", rules, "", cardmatch.Options{MetadataKey: "x", LanguageOf: func(string) string { return "python" }})
	if err != nil {
		t.Fatal(err)
	}
	if !a.ReadsValueBindings() {
		t.Error("ReadsValueBindings() = false for a ruleset with extract")
	}
}

// A ruleset with no extract asks for no value bindings.
func TestReadsValueBindingsOff(t *testing.T) {
	rules := t.TempDir()
	file := "format: scanoss-cards/4\nrules:\n  acme.pool:\n    severity: INFO\n    message: m\n    x: {kind: pool, n: $X}\ncards:\n- rule: acme.pool\n  match: {call: [acme.Pool], args: {0: {bind: X}}}\n"
	if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := cardmatch.Load("", rules, "", cardmatch.Options{MetadataKey: "x", LanguageOf: func(string) string { return "python" }})
	if err != nil {
		t.Fatal(err)
	}
	if a.ReadsValueBindings() {
		t.Error("ReadsValueBindings() = true for a ruleset without extract")
	}
}

// A variable a card binds at another call of the function (`with`) reads
// the literal its name holds there, unless the calls disagree on it.
func TestExtractFromAnotherCall(t *testing.T) {
	cards := `rules:
  acme.launch:
    severity: INFO
    message: m
    x: {kind: launch, mode: $MODE, opts_expr: $O.expr}
cards:
- rule: acme.launch
  match: {call: [acme.Worker], args: {command: {bind: C}}}
  with: [{call: [acme.configure], args: {0: {bind: O}}}]
  extract: {MODE: O.mode}
`
	src := `from acme import Worker, configure

OPTS = {"mode": "fast"}

def named():
    configure(OPTS)
    return Worker(command="x")

def inline():
    configure({"mode": "slow"})
    return Worker(command="y")

def changed():
    opts = {"mode": "first"}
    configure(opts)
    opts["mode"] = "second"
    configure(opts)
    return Worker(command="z")
`
	got := valueFindings(t, "python", "python", cards, map[string]string{"app.py": src})
	checkValues(t, got,
		`acme.launch@07 {"kind":"launch","mode":"fast"}`,
		`acme.launch@11 {"kind":"launch","mode":"slow"}`,
		`acme.launch@18 {"kind":"launch","opts_expr":"opts"}`,
	)
}
