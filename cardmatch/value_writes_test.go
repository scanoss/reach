// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch_test

import (
	"fmt"
	"testing"
)

type laterWriteCase struct {
	name string
	src  string
	want []string
}

// pyArgs is the acme.launch finding of `Worker(command="x", args=...)`: args
// is the JSON value read, or "" when only the source text of name is known.
func pyArgs(line int, args, name string) string {
	if args == "" {
		return fmt.Sprintf(`acme.launch@%02d {"args_expr":%q,"command":"x","kind":"launch","label":"run x"}`, line, name)
	}
	return fmt.Sprintf(`acme.launch@%02d {"args":%s,"command":"x","kind":"launch","label":"run x"}`, line, args)
}

// jsArgs is pyArgs for `new Worker({ command: "x", args: ... })`.
func jsArgs(line int, args, name string) string {
	if args == "" {
		return fmt.Sprintf(`acme.launch@%02d {"args_expr":%q,"command":"x","kind":"launch"}`, line, name)
	}
	return fmt.Sprintf(`acme.launch@%02d {"args":%s,"command":"x","kind":"launch"}`, line, args)
}

// A name passed to a call reads as the literal it was assigned only when no
// other write can have reached the call; any such write leaves only its text.
func TestValuesLaterWritesPython(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"if arm assigns, call in else arm", `from acme import Worker

def f(c):
    servers = load()
    if c:
        servers = ["a"]
    else:
        Worker(command="x", args=servers)
`, []string{pyArgs(8, "", "servers")}},
		{"try arm assigns, call in except arm", `from acme import Worker

def f():
    servers = load()
    try:
        servers = ["a"]
        risky()
    except Exception:
        Worker(command="x", args=servers)
`, []string{pyArgs(9, "", "servers")}},
		{"elif arm assigns, call in else arm", `from acme import Worker

def f(a, b):
    servers = load()
    if a:
        pass
    elif b:
        servers = ["a"]
    else:
        Worker(command="x", args=servers)
`, []string{pyArgs(10, "", "servers")}},
		// A class body's names are not visible in its methods.
		{"class body name read from a method", `from acme import Worker

A = ["module"]


class Holder:
    A = ["class"]

    def run(self):
        return Worker(command="x", args=A)
`, []string{pyArgs(10, `["module"]`, "")}},
		{"star import after the assignment", `from acme import Worker

A = ["a"]
from other import *
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"match capture pattern binds the name", `from acme import Worker

def f(x):
    A = ["a"]
    match x:
        case A:
            pass
    Worker(command="x", args=A)
`, []string{pyArgs(8, "", "A")}},
		{"exec after the assignment", `import sys
from acme import Worker

A = ["a"]
exec("A = ['b']")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"globals() write after the assignment", `import sys
from acme import Worker

A = ["a"]
globals()["A"] = ["b"]
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"setattr on the module after the assignment", `import sys
from acme import Worker

A = ["a"]
setattr(sys.modules[__name__], "A", ["b"])
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"mutation through an alias", `from acme import Worker

A = ["a"]
B = A
B.append("b")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"reassigned earlier on the call's line", `from acme import Worker

A = ["a"]; A = load(); Worker(command="x", args=A)
`, []string{pyArgs(3, "", "A")}},
		{"assigned later on the call's line", `from acme import Worker

Worker(command="x", args=A); A = ["late"]
`, []string{pyArgs(3, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": tc.src}), tc.want...)
		})
	}
}

// The JavaScript counterpart of TestValuesLaterWritesPython; a block scopes
// its const and let names.
func TestValuesLaterWritesJavaScript(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"block-scoped const shadows the outer one", `import { Worker } from "acme";

const A = ["a"];
{
  const A = ["b"];
  new Worker({ command: "x", args: A });
}
new Worker({ command: "x", args: A });
`, []string{jsArgs(6, `["b"]`, ""), jsArgs(8, `["a"]`, "")}},
		{"eval after a let", `import { Worker } from "acme";

let A = ["a"];
eval("A = ['b']");
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"Object.defineProperty on the object", `import { Worker } from "acme";

const A = { command: "a" };
Object.defineProperty(A, "command", { value: "b" });
new Worker(A);
`, []string{`acme.launch@05 {"kind":"launch","opts_expr":"A"}`}},
		{"Reflect.set on the object", `import { Worker } from "acme";

const A = { command: "a" };
Reflect.set(A, "command", "b");
new Worker(A);
`, []string{`acme.launch@05 {"kind":"launch","opts_expr":"A"}`}},
		{"Object.assign on the object", `import { Worker } from "acme";

const A = { command: "a" };
Object.assign(A, { command: "b" });
new Worker(A);
`, []string{`acme.launch@05 {"kind":"launch","opts_expr":"A"}`}},
		{"non-null assertion on the name", `import { Worker } from "acme";

const A = ["a"];
new Worker({ command: "x", args: A! });
`, []string{jsArgs(4, `["a"]`, "")}},
		{"if arm assigns a let, call in else arm", `import { Worker } from "acme";

function f(c) {
  let A = load();
  if (c) {
    A = ["a"];
  } else {
    new Worker({ command: "x", args: A });
  }
}
`, []string{jsArgs(8, "", "A")}},
		{"try arm assigns a let, call in catch arm", `import { Worker } from "acme";

function f() {
  let A = load();
  try {
    A = ["a"];
    risky();
  } catch (e) {
    new Worker({ command: "x", args: A });
  }
}
`, []string{jsArgs(9, "", "A")}},
		// The right operand of && may not run.
		{"assignment behind a short-circuit", `import { Worker } from "acme";

let A = ["a"];
c && (A = ["b"]);
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "node", "javascript", acmeJSCards, map[string]string{"app.ts": tc.src}), tc.want...)
		})
	}
}

// A list or map handed to other code before the call is no longer known; a
// string is, until its name is given another value.
func TestValuesHandedOnPython(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"a map passed to another call", `from acme import Worker

A = {"k": "a"}
log(A)
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"a list used as a receiver", `from acme import Worker

A = ["a"]
A.copy()
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"a string kept in another map", `from acme import Worker

A = "a"
config = {}
config["late"] = {"k": A}
log(A)
Worker(command="x", args=A)
`, []string{pyArgs(7, `"a"`, "")}},
		{"a tuple of strings passed to another call", `from acme import Worker

A = ("a", "b")
log(A)
Worker(command="x", args=A)
`, []string{pyArgs(5, `["a","b"]`, "")}},
		{"a string rebound through globals()", `from acme import Worker

A = "a"
globals()["A"] = "b"
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"a string given another value in a loop", `from acme import Worker

A = "a"
for A in rows:
    pass
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": tc.src}), tc.want...)
		})
	}
}

func TestValuesHandedOnJavaScript(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"an object passed to another call", `import { Worker } from "acme";

const A = { k: "a" };
log(A);
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"a string kept in another object", `import { Worker } from "acme";

const A = "a";
const config = {};
config.late = { k: A };
log(A);
new Worker({ command: "x", args: A });
`, []string{jsArgs(7, `"a"`, "")}},
		{"a string given another value by a pattern", `import { Worker } from "acme";

let A = "a";
[A] = rows;
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "node", "javascript", acmeJSCards, map[string]string{"app.ts": tc.src}), tc.want...)
		})
	}
}
