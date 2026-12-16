// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"
	"testing"

	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/python"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

// heldAt is the literal A holds where src reads it as `run(A)`, the last
// such call when there are several: "" when it is not known.
func heldAt(t *testing.T, grammar *sitter.Language, syntax *bindingSyntax, src string, dynamic bool) string {
	t.Helper()
	root := parseValueSource(t, grammar, src)
	at := strings.LastIndex(src, "run(A)")
	if at < 0 {
		t.Fatalf("no run(A) in %q", src)
	}
	use := root
	for narrowed := true; narrowed; {
		narrowed = false
		for i := 0; i < int(use.NamedChildCount()); i++ {
			if child := use.NamedChild(i); int(child.StartByte()) <= at+4 && at+5 <= int(child.EndByte()) {
				use, narrowed = child, true
				break
			}
		}
	}
	held, _ := newHeldNames(collectValueWrites(root, []byte(src), syntax), dynamic).resolve("A", use)
	if held == nil {
		return ""
	}
	return held.value.Content([]byte(src))
}

// A name resolves to the literal it holds only when nothing else can have
// written it by the time the call runs.
func TestHeldNamesPython(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"a module constant", "A = 'x'\nrun(A)\n", "'x'"},
		{"the last assignment before the call", "A = 'x'\nA = 'y'\nrun(A)\nA = 'z'\n", "'y'"},
		{"assigned something else since", "A = 'x'\nA = load()\nrun(A)\n", ""},
		{"assigned earlier on the call's line", "A = 'x'; A = load(); run(A)\n", ""},
		{"assigned later on the call's line", "run(A); A = 'x'\n", ""},
		{"written into since", "A = ['x']\nA.append('y')\nrun(A)\n", ""},
		{"written into later", "A = 'x'\nrun(A)\nA += 'y'\n", "'x'"},
		{"given to another name", "A = ['x']\nB = A\nrun(A)\n", "['x']"},
		{"changed through another name since", "A = ['x']\nB = [A]\nB[0].append(1)\nrun(A)\n", ""},
		{"read where a comprehension binds the name", "A = ['x']\n[run(A) for A in rows]\n", ""},
		{"written through a subscript", "A = {'k': []}\nA['k'].append(1)\nrun(A)\n", ""},
		{"assigned in a branch the call is outside of", "A = 'x'\nif flag:\n    A = 'y'\nrun(A)\n", ""},
		{"assigned in the branch the call is in", "if flag:\n    A = 'y'\n    run(A)\n", "'y'"},
		{"assigned in another arm of the branch", "A = load()\nif flag:\n    A = 'y'\nelse:\n    run(A)\n", ""},
		{"assigned in the try block, read in its handler", "A = load()\ntry:\n    A = 'y'\nexcept E:\n    run(A)\n", ""},
		{"assigned later in a loop around the call", "A = 'x'\nfor i in items:\n    run(A)\n    A = 'y'\n", ""},
		{"written into in a loop around the call", "A = ['x']\nfor i in items:\n    run(A)\n    A.append(i)\n", ""},
		{"a local", "def f():\n    A = 'x'\n    run(A)\n", "'x'"},
		{"a local shadows the module's name", "A = 'x'\ndef f():\n    A = load()\n    run(A)\n", ""},
		{"a parameter", "A = 'x'\ndef f(A):\n    run(A)\n", ""},
		{"a module constant read from a function", "A = 'x'\ndef f():\n    run(A)\n", "'x'"},
		{"a module name assigned twice, read from a function", "A = 'x'\nA = 'y'\ndef f():\n    run(A)\n", ""},
		{"a module name a function declares global", "A = 'x'\ndef g():\n    global A\n    A = 'y'\ndef f():\n    run(A)\n", ""},
		{"a closure variable", "def f():\n    A = 'x'\n    def g():\n        run(A)\n", "'x'"},
		{"a closure variable a nested function writes into", "def f():\n    A = ['x']\n    def g():\n        A.append(1)\n    run(A)\n", ""},
		{"another function's local", "def f():\n    A = 'x'\ndef g():\n    run(A)\n", ""},
		{"a class body's name, read in the body", "class K:\n    A = 'x'\n    run(A)\n", "'x'"},
		{"a class body's name is not a method's", "A = 'm'\nclass K:\n    A = 'x'\n    def f(self):\n        run(A)\n", "'m'"},
		{"an import", "A = 'x'\nfrom lib import A\nrun(A)\n", ""},
		{"a star import since", "A = 'x'\nfrom lib import *\nrun(A)\n", ""},
		{"a star import before", "from lib import *\nA = 'x'\ndef f():\n    run(A)\n", "'x'"},
		{"a star import after, read from a function", "A = 'x'\nfrom lib import *\ndef f():\n    run(A)\n", ""},
		{"a case pattern captures the name", "A = 'x'\nmatch v:\n    case A:\n        pass\nrun(A)\n", ""},
		{"a name never assigned a literal", "run(A)\n", ""},
	} {
		if got := heldAt(t, python.GetLanguage(), pythonBindingSyntax, tc.src, false); got != tc.want {
			t.Errorf("%s: A holds %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestHeldNamesNode(t *testing.T) {
	for _, tc := range []struct{ name, src, want string }{
		{"a const", "const A = ['x'];\nrun(A);\n", "['x']"},
		{"a let assigned in its function", "function f() {\n  let A;\n  A = 'y';\n  run(A);\n}\n", "'y'"},
		{"an outer variable a function assigns", "let A = 'x';\nfunction g() { A = 'y'; }\nfunction f() {\n  run(A);\n}\n", ""},
		{"a block's const shadows the outer one", "const A = 'x';\n{\n  const A = 'y';\n  run(A);\n}\n", "'y'"},
		{"a block's const ends with the block", "const A = 'x';\n{\n  const A = 'y';\n}\nrun(A);\n", "'x'"},
		{"a var belongs to its function", "function f() {\n  { var A = 'y'; }\n  run(A);\n}\n", "'y'"},
		{"assigned in another arm of the branch", "let A = load();\nif (c) { A = 'y'; } else { run(A); }\n", ""},
		{"assigned in the try block, read in its handler", "let A = load();\ntry { A = 'y'; } catch (e) { run(A); }\n", ""},
		{"assigned behind a short-circuit", "let A = 'x';\nc && (A = 'y');\nrun(A);\n", ""},
		{"an object another call writes into", "const A = { k: 1 };\nObject.assign(A, B);\nrun(A);\n", ""},
		{"a catch parameter", "const A = 'x';\ntry {} catch (A) { run(A); }\n", ""},
	} {
		if got := heldAt(t, typescript.GetLanguage(), nodeBindingSyntax, tc.src, false); got != tc.want {
			t.Errorf("%s: A holds %q, want %q", tc.name, got, tc.want)
		}
	}
}

// A file that binds names from text resolves none of those it can bind so:
// the file's own in Python, a function's too in JavaScript.
func TestHeldNamesDynamic(t *testing.T) {
	module, local := "A = 'x'\nrun(A)\n", "def f():\n    A = 'x'\n    run(A)\n"
	if got := heldAt(t, python.GetLanguage(), pythonBindingSyntax, module, true); got != "" {
		t.Errorf("a module name holds %q", got)
	}
	if got := heldAt(t, python.GetLanguage(), pythonBindingSyntax, local, true); got != "'x'" {
		t.Errorf("a Python local holds %q, want 'x'", got)
	}
	if got := heldAt(t, typescript.GetLanguage(), nodeBindingSyntax, "function f() {\n  const A = 'x';\n  run(A);\n}\n", true); got != "" {
		t.Errorf("a JavaScript local holds %q", got)
	}
}
