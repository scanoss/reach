// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch_test

import "testing"

// Each case changes a value after it is assigned; the call must not report the stale literal.
func TestReviewWrongValuesPython(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"nested name reassigned before the call", `from acme import Worker

X = "a"
A = [X]
X = "b"
Worker(command="x", args=A)
`, []string{pyArgs(6, `["a"]`, "")}},
		{"nested name shadowed in the calling function", `from acme import Worker

X = "a"
A = [X]

def f():
    X = "b"
    Worker(command="x", args=A)
`, []string{pyArgs(8, `["a"]`, "")}},
		{"method mutation on a subscript", `from acme import Worker

A = {"k": ["a"]}
A["k"].append("b")
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"alias through a container element", `from acme import Worker

A = ["a"]
B = [A]
B[0].append("b")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"alias through a subscript", `from acme import Worker

A = {"k": ["a"]}
B = A["k"]
B.append("b")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"comprehension target named like the module name", `from acme import Worker

A = ["a"]
[Worker(command="x", args=A) for A in [["b"]]]
`, []string{pyArgs(4, "", "A")}},
		{"global write from a method of a class with the same attribute", `from acme import Worker

A = ["a"]

class C:
    A = ["x"]

    def m(self):
        global A
        A = ["b"]

C().m()
Worker(command="x", args=A)
`, []string{pyArgs(13, "", "A")}},
		{"global write from a function nested in one with the same local", `from acme import Worker

A = ["a"]

def outer():
    A = ["z"]

    def inner():
        global A
        A = ["b"]
    inner()

outer()
Worker(command="x", args=A)
`, []string{pyArgs(14, "", "A")}},
		{"set difference_update", `from acme import Worker

A = {"a", "b"}
A.difference_update({"a"})
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"dunder setitem", `from acme import Worker

A = ["a"]
A.__setitem__(0, "b")
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"conditional alias", `from acme import Worker

def f(c):
    A = ["a"]
    B = A if c else []
    B.append("b")
    Worker(command="x", args=A)
`, []string{pyArgs(7, "", "A")}},
		{"walrus alias", `from acme import Worker

A = ["a"]
(B := A).append("b")
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"tuple alias", `from acme import Worker

A = ["a"]
B, C = A, None
B.append("b")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"loop variable alias", `from acme import Worker

A = [["a"]]
for item in A:
    item.append("b")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"getattr method call", `from acme import Worker

A = ["a"]
getattr(A, "append")("b")
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"f-string with a name", `from acme import Worker

def f(x):
    A = f"{x}"
    Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
		{"default argument alias", `from acme import Worker

A = ["a"]

def g(x=A):
    x.append("b")

g()
Worker(command="x", args=A)
`, []string{pyArgs(9, "", "A")}},
		{"while loop writes after the call", `from acme import Worker

def f():
    A = ["a"]
    while True:
        Worker(command="x", args=A)
        A.append("b")
`, []string{pyArgs(6, "", "A")}},
		{"lambda writes and runs", `from acme import Worker

A = ["a"]
(lambda: A.append("b"))()
Worker(command="x", args=A)
`, []string{pyArgs(5, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": tc.src}), tc.want...)
		})
	}
}

func TestReviewWrongValuesJavaScript(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"nested name reassigned before the call", `import { Worker } from "acme";

let X = "a";
const A = [X];
X = "b";
new Worker({ command: "x", args: A });
`, []string{jsArgs(6, `["a"]`, "")}},
		{"nested name shadowed in the calling function", `import { Worker } from "acme";

const X = "a";
const A = [X];
function f() {
  const X = "b";
  new Worker({ command: "x", args: A });
}
`, []string{jsArgs(7, `["a"]`, "")}},
		{"method mutation on a member", `import { Worker } from "acme";

const A = { k: ["a"] };
A.k.push("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"alias through a member", `import { Worker } from "acme";

const A = { k: ["a"] };
const B = A.k;
B.push("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(6, "", "A")}},
		{"subscript method call", `import { Worker } from "acme";

const A = ["a"];
A["push"]("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"as cast receiver", `import { Worker } from "acme";

const A = ["a"];
(A as string[]).push("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"prototype call", `import { Worker } from "acme";

const A = ["a"];
Array.prototype.push.call(A, "b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"destructuring alias", `import { Worker } from "acme";

const A = ["a"];
const [B] = [A];
B.push("b");
new Worker({ command: "x", args: [A] });
`, []string{jsArgs(6, "", "[A]")}},
		{"for-of alias", `import { Worker } from "acme";

const A = { k: ["a"] };
for (const v of Object.values(A)) v.push("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"optional chain push", `import { Worker } from "acme";

const A = ["a"];
A?.push("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"for-of assigns an outer let", `import { Worker } from "acme";

let A = ["a"];
for (A of [["b"]]) {}
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"array destructuring assignment", `import { Worker } from "acme";

let A = ["a"];
[A] = [["b"]];
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"object destructuring assignment", `import { Worker } from "acme";

let A = ["a"];
({ A } = { A: ["b"] });
new Worker({ command: "x", args: A });
`, []string{jsArgs(5, "", "A")}},
		{"template string with a name", `import { Worker } from "acme";

function f(x) {
  const A = ` + "`${x}`" + `;
  new Worker({ command: "x", args: A });
}
`, []string{jsArgs(5, "", "A")}},
		{"loop writes after the call", `import { Worker } from "acme";

function f() {
  let A = ["a"];
  for (;;) {
    new Worker({ command: "x", args: A });
    A = ["b"];
  }
}
`, []string{jsArgs(6, "", "A")}},
		{"var hoisted in a block", `import { Worker } from "acme";

var A = ["a"];
function f(c) {
  new Worker({ command: "x", args: A });
  if (c) { var A = ["b"]; }
}
`, []string{jsArgs(5, "", "A")}},
		{"satisfies alias", `import { Worker } from "acme";

const A = ["a"];
const B = A satisfies string[];
B.push("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(6, "", "A")}},
		{"logical assignment", `import { Worker } from "acme";

let A = ["a"];
A ||= ["b"];
A &&= ["c"];
new Worker({ command: "x", args: A });
`, []string{jsArgs(6, "", "A")}},
		{"block const of another call shadows the parameter", `import { Worker } from "acme";

function f(A) {
  {
    const A = ["b"];
    log(A);
  }
  new Worker({ command: "x", args: A });
}
`, []string{jsArgs(8, "", "A")}},
		{"comma alias", `import { Worker } from "acme";

const A = ["a"];
const B = (0, A);
B.push("b");
new Worker({ command: "x", args: A });
`, []string{jsArgs(6, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "node", "javascript", acmeJSCards, map[string]string{"app.ts": tc.src}), tc.want...)
		})
	}
}
