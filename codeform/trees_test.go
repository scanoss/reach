// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package codeform

import (
	"errors"
	"strings"
	"testing"
)

// Each language: the fix of one function, and copies of it that a formatter or
// a compiler rewrote.
func TestJudgeReadsLanguages(t *testing.T) {
	for file, tc := range map[string]struct {
		old, fixed, function string
		copyAs               string // the file of the copy, when not file
		rewritten            string // the old body, written another way
	}{
		"a.py": {
			"class S:\n    def fetch(self, name):\n        \"\"\"Get it.\"\"\"\n        path = os.path.join(self.root, name)\n        with open(path, 'rb') as f:\n            return f.read()\n",
			"class S:\n    def fetch(self, name):\n        \"\"\"Get it.\"\"\"\n        path = os.path.realpath(os.path.join(self.root, name))\n        if not path.startswith(self.root):\n            raise ValueError(name)\n        with open(path, 'rb') as f:\n            return f.read()\n",
			"fetch", "",
			"def fetch(self, name):\n  # another comment\n  path = os.path.join(\n    self.root,\n    name,\n  )\n  with open(path, \"rb\") as f:\n    return f.read()\n",
		},
		"A.java": {
			"class A {\n  /** Reads. */\n  byte[] read(String name) throws IOException {\n    File f = new File(root, name);\n    return Files.readAllBytes(f.toPath());\n  }\n}\n",
			"class A {\n  /** Reads. */\n  byte[] read(String name) throws IOException {\n    File f = new File(root, name).getCanonicalFile();\n    if (!f.getPath().startsWith(root)) throw new IOException(name);\n    return Files.readAllBytes(f.toPath());\n  }\n}\n",
			"read", "",
			"class B {\n  byte[] read(String name) throws IOException { // here\n    File f = new File(root, name); return Files.readAllBytes(f.toPath()); }\n}\n",
		},
		"a.ts": {
			"export class M {\n  private merge(target: Obj, source: Obj): Obj {\n    for (const key of Object.keys(source)) {\n      target[key] = source[key];\n    }\n    return target;\n  }\n}\n",
			"export class M {\n  private merge(target: Obj, source: Obj): Obj {\n    for (const key of Object.keys(source)) {\n      if (key === '__proto__') continue;\n      if (key === 'constructor') { continue; }\n      Object.defineProperty(target, key, { value: source[key] });\n    }\n    return target;\n  }\n}\n",
			"merge", "dist/a.js",
			"class M {\n  merge(target, source) {\n    for (const key of Object.keys(source)) {\n      target[key] = source[key]\n    }\n    return target\n  }\n}\n",
		},
		"a.rs": {
			"impl R {\n    pub fn get(&self, i: usize) -> Option<&'a u8> {\n        let p = unsafe { self.ptr.add(i) };\n        unsafe { p.as_ref() }\n    }\n}\n",
			"impl R {\n    pub fn get(&self, i: usize) -> Option<&'a u8> {\n        if i >= self.len {\n            return None;\n        }\n        let p = self.data.get(i)?;\n        Some(p)\n    }\n}\n",
			"get", "",
			"fn get(&self, i: usize) -> Option<&'a u8> { /* x */ let p = unsafe { self.ptr.add(i) }; unsafe { p.as_ref() } }\n",
		},
		"a.rb": {
			"def render(name)\n  body = \"<b>\" + name + \"</b>\"\n  cache[name] = body\n  body.html_safe\nend\n",
			"def render(name)\n  body = \"<b>\" + CGI.escapeHTML(name) + \"</b>\"\n  cache[name] = body\n  raw(body)\nend\n",
			"render", "",
			"  def render(name) # x\n    body = '<b>' + name + '</b>'\n    cache[name] = body\n    body.html_safe\n  end\n",
		},
		"A.cs": {
			"class A {\n  public string Load(string name) {\n    var path = Path.Combine(root, name);\n    return File.ReadAllText(path);\n  }\n}\n",
			"class A {\n  public string Load(string name) {\n    var path = Path.GetFullPath(Path.Combine(root, name));\n    if (!path.StartsWith(root)) throw new IOException(name);\n    return File.ReadAllText(path, Encoding.UTF8);\n  }\n}\n",
			"Load", "",
			"class B {\n  // copied\n  public string Load(string name) { var path = Path.Combine(root, name); return File.ReadAllText(path); }\n}\n",
		},
	} {
		t.Run(file, func(t *testing.T) {
			forms := compile(t, file, tc.old, tc.fixed)
			if len(forms) != 1 || forms[0].Function != tc.function {
				t.Fatalf("forms = %+v, want one of %s", forms, tc.function)
			}
			at := tc.copyAs
			if at == "" {
				at = file
			}
			for src, want := range map[string]State{tc.old: Old, tc.fixed: New} {
				if got := judge(t, forms[0], file, src); got.State != want {
					t.Errorf("%s, want %s:\n%s", got.State, want, src)
				}
			}
			if got := judge(t, forms[0], at, tc.rewritten); got.State != Old || got.Function != tc.function {
				t.Errorf("rewritten copy: %+v", got)
			}
		})
	}
}

// A JavaScript function takes the name of what holds it, and a module that is
// one function does not hide the ones inside.
func TestJavaScriptNames(t *testing.T) {
	const body = "(a, b) { return a.map(x => x + b).filter(Boolean).join(sep) }"
	src := "(function (root) {\n" +
		"  function one" + body + "\n" +
		"  const two = function " + body + "\n" +
		"  exports.three = (a, b) => { return a.map(x => x + b).filter(Boolean) }\n" +
		"  const o = { four: async function " + body + ", five" + body + " }\n" +
		"  class C { #six" + body + "\n seven = (a, b) => { return a.map(x => x + b).join(b) } }\n" +
		"  list.forEach(function " + body + ")\n" +
		"})(this)\n"
	fns, err := Functions("a.js", []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, f := range fns {
		names = append(names, f.Name)
	}
	if got := strings.Join(names, " "); got != "one two three four five #six seven" {
		t.Errorf("names = %q", got)
	}
}

func TestAChangeInsideAnInnerFunctionIsOnlyIts(t *testing.T) {
	src := func(inner string) string {
		return "def outer(items, sep):\n    def inner(value):\n        " + inner + "\n        return value.strip().lower().replace(sep, '')\n    result = [inner(i) for i in items]\n    return sep.join(result)\n"
	}
	forms := compile(t, "a.py", src("value = str(value)"), src("value = check(value, sep)"))
	if len(forms) != 1 || forms[0].Function != "inner" {
		t.Fatalf("forms = %+v", forms)
	}
}

func TestOverloadsArePairedByLikeness(t *testing.T) {
	first := "  int put(String k) { return table.insert(k, null, now(), 0, false); }\n"
	src := func(more, check string) string {
		return "class A {\n" + more + first + "  int put(String k, Object v, long ttl) { " + check + " Entry e = new Entry(k, v, ttl); queue.add(e); return e.size(); }\n}\n"
	}
	added := "  int put(byte[] raw) { return decode(raw).stream().mapToInt(x -> x.size()).sum(); }\n"
	forms := compile(t, "A.java", src("", "log(k);"), src(added, "if (ttl < 0) { throw new IllegalArgumentException(k); }"))
	if len(forms) != 1 {
		t.Fatalf("forms = %+v", forms)
	}
	if got := judge(t, forms[0], "B.java", src("", "log(k);")); got.State != Old || got.StartLine != 3 {
		t.Errorf("the changed overload reads %+v", got)
	}
}

func TestRustTestsAreNotCode(t *testing.T) {
	src := "fn code(a: u8) -> u8 { let b = a + 1; b * 2 }\n#[test]\nfn checks_it() { assert_eq!(code(1), 4); assert_eq!(code(2), 6); }\n#[cfg(test)]\nmod tests {\n  fn helper(a: u8) -> u8 { let b = a + 1; b * 2 }\n}\n"
	fns, err := Functions("a.rs", []byte(src))
	if err != nil || len(fns) != 1 || fns[0].Name != "code" {
		t.Fatalf("functions = %+v, %v", fns, err)
	}
}

func TestMinifiedIsRefused(t *testing.T) {
	src := strings.Repeat("function a(b,c){return b+c*2};", 300)
	if _, err := Functions("a.min.js", []byte(src)); !errors.Is(err, ErrMinified) {
		t.Fatalf("err = %v", err)
	}
}

func FuzzTreeFunctions(f *testing.F) {
	exts := []string{"a.py", "a.java", "a.js", "a.ts", "a.tsx", "a.rs", "a.rb", "a.cs"}
	f.Add(uint8(0), []byte("def f(:\n  '"))
	f.Add(uint8(2), []byte("a = { b(c) { `${"))
	f.Fuzz(func(t *testing.T, i uint8, src []byte) {
		if _, err := Functions(exts[int(i)%len(exts)], src); err != nil && !errors.Is(err, ErrMinified) {
			t.Fatal(err)
		}
	})
}
