// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCPythonMethods(t *testing.T) {
	root := t.TempDir()
	for path, src := range map[string]string{
		"python/ext.c": `
 // PyMethodDef fake[] = {{"fake", encode, 0, NULL}};
 static PyMethodDef methods[] = {
 {"dump", (PyCFunction)encode, METH_VARARGS, NULL},
 {"dumps", (PyCFunction)encode, METH_VARARGS, NULL},
 {"loads", decode, METH_VARARGS, NULL},
 {NULL,NULL,0,NULL}};
 static PyMethodDef unused[] = {{"other",decode,0,NULL}};
 static struct PyModuleDef def = {PyModuleDef_HEAD_INIT,"demo",NULL,-1,methods};
 PyMODINIT_FUNC PyInit_demo(void){return PyModule_Create(&def);}
 int encode(void){return write_json();}
 int decode(void){return read_json();}
 `,
		"lib/codec.c": `int write_json(void){return 1;} int read_json(void){return 2;}`,
	} {
		p := filepath.Join(root, path)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(src), 0600); err != nil {
			t.Fatal(err)
		}
	}
	py := &CallGraph{Functions: map[string]*FunctionDecl{}, Callers: map[string][]string{}}
	b := NewBuilderForEcosystem("python", NewParserForEcosystem("python"))
	if err := b.AddCPythonExtensions(py, root); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"demo.dump", "demo.dumps", "demo.loads"} {
		f := py.Functions[name]
		if f == nil || len(f.Calls) != 1 {
			t.Fatalf("missing export %s", name)
		}
		impl := py.Functions[f.Calls[0].Callee.String()]
		want := "write_json"
		if name == "demo.loads" {
			want = "read_json"
		}
		if impl == nil || len(impl.Calls) != 1 || impl.Calls[0].Callee.Name != want || py.Functions[impl.Calls[0].Callee.String()] == nil {
			t.Fatalf("%s: wrong native path", name)
		}
	}
	for _, name := range []string{"demo.other", "demo.fake"} {
		if py.Functions[name] != nil {
			t.Fatal(name)
		}
	}
}

func TestCPythonRegistration(t *testing.T) {
	const src = `static PyMethodDef methods[]={{"go",run,0,NULL}};
 static struct PyModuleDef def={PyModuleDef_HEAD_INIT,"demo",NULL,-1,methods};`
	for _, body := range []string{
		"PyMODINIT_FUNC PyInit_other(void){return PyModule_Create(&def);}",
		"PyMODINIT_FUNC PyInit_demo(void){return NULL;} void other(){PyModule_Create(&def);}",
		"/* PyMODINIT_FUNC PyInit_demo(void){return PyModule_Create(&def);} */",
	} {
		if got := pyMethods("module.c", []byte(src+body)); len(got) != 0 {
			t.Errorf("unregistered methods: %v", got)
		}
	}
}

func TestCPythonCallbackScope(t *testing.T) {
	root := t.TempDir()
	const src = `
 static int read_value(void){return 1;}
 static int write_value(void){return 2;}
 static int (*table[])(void)={read_value,write_value};
 static int parse(void){struct Handler h={read_value}; return consume(&h);}
 static int emit(void){return table[1]();}
 static PyMethodDef methods[]={{"loads",parse,0,NULL},{"dumps",emit,0,NULL},{"existing",parse,0,NULL},{"dup",parse,0,NULL},{"dup",emit,0,NULL}};
 static struct PyModuleDef def={PyModuleDef_HEAD_INIT,"demo",NULL,-1,methods};
 PyMODINIT_FUNC PyInit_demo(void){return PyModule_Create(&def);}`
	if err := os.WriteFile(filepath.Join(root, "mod.c"), []byte(src), 0600); err != nil {
		t.Fatal(err)
	}
	existing := &FunctionDecl{ID: FunctionID{Package: "demo", Name: "existing"}}
	py := &CallGraph{Functions: map[string]*FunctionDecl{"demo.existing": existing}}
	b := NewBuilderForEcosystem("python", NewParserForEcosystem("python"))
	if err := b.AddCPythonExtensions(py, root); err != nil {
		t.Fatal(err)
	}
	if py.Functions["demo.existing"] != existing || py.Functions["demo.dup"] != nil {
		t.Fatal("overwritten or ambiguous export")
	}
	if f := py.Functions["demo.parse"]; f == nil || len(f.Calls) != 1 || f.Calls[0].Callee.String() != "demo.read_value" || py.Functions["demo.read_value"] == nil {
		t.Fatal("missing local callback")
	}
	if f := py.Functions["demo.emit"]; f == nil || len(f.Calls) != 0 || py.Functions["demo.write_value"] != nil {
		t.Fatal("file-scope table leaked callbacks")
	}
}
