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
		entry := ""
		if f.Each != nil {
			entry = fmt.Sprintf("[%s#%d:%d]", f.Each.Key, f.Each.Index, f.Col)
		}
		out = append(out, fmt.Sprintf("%s@%02d%s %s", f.RuleID, f.Line, entry, meta))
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

// each reports one finding per entry of a map, at the entry's line and
// column, wherever the map is written; a value that is no literal map or list
// reports once with its text, and an empty literal reports nothing.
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
    return Pool(workers=[{"command": "x"}, {"command": "x"}])


def opaque(workers):
    return Pool(workers)


def empty():
    return Pool({})


def one_line():
    return Pool({"p": {"command": "x"}, "q": {"command": "x"}})
`
	got := valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": src})
	checkValues(t, got,
		`acme.pool@04[a#0:5] {"command":"python","first":"a.py","kind":"pool","name":"a"}`,
		`acme.pool@05[b#1:5] {"kind":"pool","name":"b","url":"http://localhost:8000/x"}`,
		`acme.pool@12[one#0:13] {"command":"npx","first":"-y","kind":"pool","name":"one"}`,
		`acme.pool@13[two#1:13] {"kind":"pool","name":"two","url_expr":"url"}`,
		`acme.pool@23[#0:26] {"command":"x","kind":"pool"}`,
		`acme.pool@23[#1:44] {"command":"x","kind":"pool"}`,
		`acme.pool@27 {"kind":"pool","workers_expr":"workers"}`,
		`acme.pool@35[p#0:18] {"command":"x","kind":"pool","name":"p"}`,
		`acme.pool@35[q#1:41] {"command":"x","kind":"pool","name":"q"}`,
	)
}

// A name resolves to the literal it was assigned only when nothing else can
// have written it before the call.
func TestLetStaleValuesPython(t *testing.T) {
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
  acme.pool:
    severity: INFO
    message: m
    x: {kind: pool, name: $NAME, name_expr: $NAME.expr, command: $COMMAND, args: $ARGS, url: $URL, url_expr: $URL.expr, worker_expr: $W.expr, config_expr: $CONFIG.expr}
  acme.launch:
    severity: INFO
    message: m
    x: {kind: launch, command: $COMMAND, args: $ARGS, args_expr: $ARGS.expr, opts_expr: $OPTS.expr}
cards:
- rule: acme.pool
  javascript:
    patterns:
    - pattern-inside: |
        import { Pool } from 'acme'
        ...
    - pattern: new Pool($CONFIG, ...)
  each: {in: [CONFIG.workers, CONFIG], key: NAME, value: W}
  let: {COMMAND: W.command, ARGS: W.args, URL: [W.url.0, W.url]}
- rule: acme.launch
  site:
    callee: {bind: import, modules: ['acme'], path: '(Worker).<init>', new: true}
    method: "Worker"
    min_arity: 1
    max_arity: null
    taint: false
  let: {COMMAND: OPTS.command, ARGS: OPTS.args}
  first_of:
  - arg_pattern: "$OPTS, ..."
`

// The keys work beside a javascript: formula and a site card, first_of
// included. A path steps into a call's arguments, and a path that exists
// wins even when it is no literal.
func TestLetEachJavaScript(t *testing.T) {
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
		`acme.pool@05[math#0:3] {"args":["-y","pkg@1.0.0"],"command":"npx","kind":"pool","name":"math"}`,
		`acme.pool@06[web#1:3] {"kind":"pool","name":"web","url":"https://h.acme.com/x"}`,
		`acme.pool@11[fs#0:5] {"args":["g==0.6.2"],"command":"uvx","kind":"pool","name":"fs"}`,
		`acme.pool@12[far#1:5] {"kind":"pool","name":"far","url_expr":"process.env.FAR"}`,
		`acme.pool@16 {"config_expr":"load()","kind":"pool"}`,
		`acme.pool@19 {"kind":"pool"}`,
	)
}

// A name JavaScript code writes again, a parameter of the same name, a
// spread and a computed key are never read as the literal first assigned.
func TestLetStaleAndOpenJavaScript(t *testing.T) {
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
		`acme.pool@03[math#0:16] {"command":"npx","kind":"pool","name":"math"}`,
		`acme.pool@12 {"config_expr":"BASE","kind":"pool"}`,
		`acme.pool@14[web#1:38] {"kind":"pool","name":"web","url":"https://h.acme.com/x"}`,
		`acme.pool@15[#0:29] {"kind":"pool","worker_expr":"more"}`,
		`acme.pool@15[web#1:38] {"kind":"pool","name":"web","url":"https://h.acme.com/x"}`,
		`acme.pool@16[[name]#0:29] {"command":"y","kind":"pool","name_expr":"[name]"}`,
	)
}

// Without a key variable each reads one element or a list of them, a path
// steps into a constructor's arguments, a path may hold only for a string
// that matches, a dict that unpacks another reads its entries, and a named
// regex group stays the string it matched.
func TestEachElementsAndConditionsPython(t *testing.T) {
	cards := `rules:
  acme.join:
    severity: INFO
    message: m
    x: {kind: join, command: $COMMAND, url: $URL, script: $SCRIPT, target_expr: $T.expr, mode: $MODE, raw: $QUOTED}
cards:
- rule: acme.join
  match: {call: [acme.join]}
  first_of:
  - args: {0: {bind: T}, mode: {regex: '^(?P<RAW>.+)$'}}
  - args: {0: {bind: T}}
  each: {in: T, value: S}
  let:
    COMMAND: S.command
    URL: [S.url, {var: S, regex: 'https?://'}]
    SCRIPT: {var: S, regex: '.*\.py$'}
    MODE: [S.options.mode, S.1]
    QUOTED: RAW
`
	src := `from acme import join, Spec

BASE = {"command": "base"}

join({"url": "http://localhost:8000/x"})
join([{"url": "https://a.acme.com/x"}, {"command": "npx"}])
join("https://b.acme.com/x", mode=["fast"])
join("server.py")
join(load())
join([Spec(command="uvx", options={"mode": "slow"}), Spec("p", "quick")])
join({**BASE, "url": "http://localhost:1/x"})
join({"command": "c", **extra})
`
	got := valueFindings(t, "python", "python", cards, map[string]string{"app.py": src})
	checkValues(t, got,
		`acme.join@05 {"kind":"join","url":"http://localhost:8000/x"}`,
		`acme.join@06[#0:7] {"kind":"join","url":"https://a.acme.com/x"}`,
		`acme.join@06[#1:40] {"command":"npx","kind":"join"}`,
		`acme.join@07 {"kind":"join","raw":"[\"fast\"]","url":"https://b.acme.com/x"}`,
		`acme.join@08 {"kind":"join","script":"server.py"}`,
		`acme.join@09 {"kind":"join","target_expr":"load()"}`,
		`acme.join@10[#0:7] {"command":"uvx","kind":"join","mode":"slow"}`,
		`acme.join@10[#1:54] {"kind":"join","mode":"quick"}`,
		`acme.join@11 {"command":"base","kind":"join","url":"http://localhost:1/x"}`,
		`acme.join@12 {"kind":"join"}`,
	)
}

// Two cards of one rule each read their own values at a call; a map larger
// than the cap reports once, and two findings that say the same are one.
func TestEachCardsAndCap(t *testing.T) {
	cards := `rules:
  acme.pool:
    severity: INFO
    message: m
    x: {kind: pool, name: $NAME, side: $SIDE}
cards:
- rule: acme.pool
  match: {call: [acme.Pool], args: {left: {bind: L}}}
  each: {in: L, key: NAME, value: W}
  let: {SIDE: W.side}
- rule: acme.pool
  match: {call: [acme.Pool], args: {right: {bind: R}}}
  each: {in: R, key: NAME, value: W}
  let: {SIDE: W.side}
`
	var big strings.Builder
	for i := 0; i < 257; i++ {
		fmt.Fprintf(&big, "\"k%d\": {}, ", i)
	}
	src := "from acme import Pool\n\nPool(left={\"a\": {\"side\": \"l\"}}, right={\"b\": {\"side\": \"r\"}})\nPool(left={" + big.String() + "})\n"
	got := valueFindings(t, "python", "python", cards, map[string]string{"app.py": src})
	checkValues(t, got,
		`acme.pool@03[a#0:12] {"kind":"pool","name":"a","side":"l"}`,
		`acme.pool@03[b#0:40] {"kind":"pool","name":"b","side":"r"}`,
		`acme.pool@04 {"kind":"pool"}`,
	)
}

// A card with a key the reader does not know is refused, and skipped under
// SkipBadCards with the rest of the ruleset loaded; let and each are checked
// at load, where a variable may not reuse a name the card binds and a
// first_of alternative may hold neither key.
func TestLetEachLoad(t *testing.T) {
	for _, tc := range []struct{ card, want string }{
		{"  match: {call: [acme.Pool]}\n  let: {A: 'B C'}\n", "let A: 'B C' is not a path"},
		{"  match: {call: [acme.Pool]}\n  let: {'a-b': X}\n", "let 'a-b' is not a variable name"},
		{"  match: {call: [acme.Pool]}\n  let: {A: {var: X, kind: map}}\n", "let A: unknown keys ['kind']"},
		{"  match: {call: [acme.Pool]}\n  let: {A: {var: X, regex: '('}}\n", "let A: regex '(' does not compile"},
		{"  match: {call: [acme.Pool]}\n  each: {in: X, item: V}\n", "unknown keys in each ['item']"},
		{"  match: {call: [acme.Pool]}\n  each: {key: K}\n", "each.in: None is not a path"},
		{"  match: {call: [acme.Pool]}\n  every: {in: X}\n", "unknown keys ['every']"},
		{"  match: {call: [acme.Pool], args: {0: {bind: X}}}\n  let: {X: X.a}\n", "X names a variable the card already binds"},
		{"  match: {call: [acme.Pool], args: {0: {regex: '(?P<G>a)'}}}\n  each: {in: Y, value: G}\n", "G names a variable the card already binds"},
		{"  match: {call: [acme.Pool]}\n  first_of:\n  - args: {0: {bind: X}}\n    let: {A: X}\n", "first_of alternative 0: let belongs at the top of the card"},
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
func TestLetInFormat3(t *testing.T) {
	rules := t.TempDir()
	file := "format: scanoss-cards/3\nrules:\n  acme.pool:\n    severity: INFO\n    message: m\n    x: {kind: pool, n: $N}\ncards:\n- rule: acme.pool\n  match: {call: [acme.Pool], args: {0: {bind: X}}}\n  let: {N: X.n}\n"
	if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte(file), 0o600); err != nil {
		t.Fatal(err)
	}
	a, err := cardmatch.Load("", rules, "", cardmatch.Options{MetadataKey: "x", LanguageOf: func(string) string { return "python" }})
	if err != nil {
		t.Fatal(err)
	}
	if !a.ReadsValueBindings() {
		t.Error("ReadsValueBindings() = false for a ruleset with let")
	}
}

// A ruleset with no let or each asks for no value bindings.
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
		t.Error("ReadsValueBindings() = true for a ruleset without let or each")
	}
}

// discardedFindings are the findings of acme.launch, as "line discarded".
func discardedFindings(t *testing.T, ecosystem, lang, cards, file, src string) []string {
	t.Helper()
	dir, rules := t.TempDir(), t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, file), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rules, "rules.cards"), []byte("format: scanoss-cards/4\n"+cards), 0o600); err != nil {
		t.Fatal(err)
	}
	parser := callgraph.NewParserForEcosystem(ecosystem, callgraph.WithValueBindings(true))
	graph, err := callgraph.NewBuilderForEcosystem(ecosystem, parser).BuildFromDirectories([]callgraph.PackageDir{{Dir: dir}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(fragbuild.Build(fragbuild.Input{Graph: graph, Ecosystem: ecosystem, ProjectRoot: dir}))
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
	var out []string
	for _, f := range found {
		out = append(out, fmt.Sprintf("%02d %v", f.Line, f.ResultDiscarded))
	}
	slices.Sort(out)
	return out
}

// A call's result is discarded only when the name it is assigned to is
// assigned again before anything can read it.
func TestResultDiscardedPython(t *testing.T) {
	src := `from acme import Worker, run

top = Worker(command="a")
top = Worker(command="b")


def overwritten():
    w = Worker(command="a")
    w = Worker(command="b")
    return w


def read_between():
    w = Worker(command="a")
    run(w)
    w = Worker(command="b")
    return w


def branch(flag):
    w = Worker(command="a")
    if flag:
        w = Worker(command="b")
    return w


def returned():
    return Worker(command="a")


def passed():
    w = run(Worker(command="a"))
    w = None
    return w


def used_by_the_next(flag):
    w = Worker(command="a")
    w = Worker(command=w.command)
    return w


def closure():
    w = Worker(command="a")

    def inner():
        return w

    w = Worker(command="b")
    return inner


def in_a_loop(items):
    for item in items:
        w = Worker(command="a")
        w = Worker(command="b")
    return w


def augmented():
    w = Worker(command="a")
    w += 1
    w = Worker(command="b")


async def awaited():
    w = await Worker(command="a")
    w = Worker(command="b")
    return w


def stored(self):
    self.w = Worker(command="a")
    self.w = Worker(command="b")
`
	got := discardedFindings(t, "python", "python", acmePyCards, "app.py", src)
	checkValues(t, got,
		"03 false", "04 false", "08 true", "09 false", "14 false", "16 false", "21 false", "23 false", "28 false", "32 false",
		"38 false", "39 false", "44 false", "49 false", "55 false", "56 false", "61 false", "63 false", "67 false", "68 false", "73 false", "74 false",
	)
}

func TestResultDiscardedJavaScript(t *testing.T) {
	src := `import { Worker, run } from "acme";

export function overwritten() {
  let w = new Worker({ command: "a" });
  w = new Worker({ command: "b" });
  return w;
}

export function constant() {
  const w = new Worker({ command: "a" });
  return w;
}

export function readBetween() {
  let w = new Worker({ command: "a" });
  run(w);
  w = new Worker({ command: "b" });
  return w;
}

export function branch(flag: boolean) {
  let w = new Worker({ command: "a" });
  if (flag) {
    w = new Worker({ command: "b" });
  }
  return w;
}

export function passed() {
  let w = run(new Worker({ command: "a" }));
  w = null;
  return w;
}

export let shared = new Worker({ command: "a" });
shared = new Worker({ command: "b" });
`
	got := discardedFindings(t, "node", "javascript", acmeJSCards, "app.ts", src)
	checkValues(t, got, "04 true", "05 false", "10 false", "15 false", "17 false", "22 false", "24 false", "30 false", "35 false", "36 false")
}
