// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch_test

import "testing"

// A value is reported only when nothing can change it before the call runs.
func TestValuesFinalReviewPython(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"mutated by a later argument of the same call", `from acme import Worker

A = ["a"]
Worker(command="x", args=A, extra=A.append("b"))
`, []string{pyArgs(4, "", "A")}},
		{"mutated inside the literal argument", `from acme import Worker

A = ["a"]
Worker(command="x", args={"k": A, "m": A.pop()})
`, []string{`acme.launch@04 {"args":{"k":{"$expr":"A"},"m":{"$expr":"A.pop()"}},"command":"x","kind":"launch","label":"run x"}`}},
		{"aliased through list arithmetic", `from acme import Worker

A = ["a"]
B = [A] + []
B[0].append("b")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
		{"aliased through list repetition", `from acme import Worker

A = ["a"]
B = [A] * 2
B[0].append("b")
Worker(command="x", args=A)
`, []string{pyArgs(6, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "python", "python", acmePyCards, map[string]string{"app.py": tc.src}), tc.want...)
		})
	}
}

func TestValuesFinalReviewJavaScript(t *testing.T) {
	for _, tc := range []laterWriteCase{
		{"mutated by a later argument of the same call", `import { Worker } from "acme";

const A = ["a"];
new Worker({ command: "x", args: A }, A.push("b"));
`, []string{jsArgs(4, "", "A")}},
		{"mutated by a later property of the same literal", `import { Worker } from "acme";

const A = ["a"];
new Worker({ command: "x", args: A, n: A.push("b") });
`, []string{jsArgs(4, "", "A")}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkValues(t, valueFindings(t, "node", "javascript", acmeJSCards, map[string]string{"app.ts": tc.src}), tc.want...)
		})
	}
}
