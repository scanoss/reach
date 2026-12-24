// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package codeform

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const before = `
int read_block(struct buf *b, const char *src, int len) {
    int total = b->used + len;
    for (int i = 0; i < len; i++) {
        b->data[b->used + i] = src[i];
    }
    b->used = total;
    return total;
}
static int checksum(const struct buf *b) {
    int sum = 0;
    for (int i = 0; i < b->used; i++) sum = sum * 31 + b->data[i];
    return sum;
}
`

const after = `
int read_block(struct buf *b, const char *src, int len) {
    if (len < 0 || len > b->size - b->used) return -1;
    int total = b->used + len;
    for (int i = 0; i < len; i++) {
        if (b->used + i >= b->size) break;
        b->data[b->used + i] = src[i];
    }
    b->used = b->used + len;
    return b->used;
}
static int checksum(const struct buf *b) {
    int sum = 0;
    for (int i = 0; i < b->used; i++) sum = sum * 31 + b->data[i];
    return sum;
}
`

func compile(t *testing.T, name, old, new string) []Form {
	t.Helper()
	forms, err := Compile(name, []byte(old), []byte(new))
	if err != nil {
		t.Fatal(err)
	}
	return forms
}

func judge(t *testing.T, f Form, name, src string) Match {
	t.Helper()
	fns, err := Functions(name, []byte(src))
	if err != nil {
		t.Fatal(err)
	}
	return Judge(f, fns)
}

func TestJudgeReadsTheFormOfACopy(t *testing.T) {
	forms := compile(t, "src/block.c", before, after)
	if len(forms) != 1 || forms[0].Function != "read_block" || forms[0].File != "src/block.c" {
		t.Fatalf("only the changed function has a form, got %+v", forms)
	}
	layout := func(s string) string {
		return "/* imported */\n" + strings.ReplaceAll(strings.ReplaceAll(s, "    ", "\t"), "{\n", "{ // note\n\n")
	}
	renamed := func(s string) string { return strings.ReplaceAll(s, "read_block", "my_read") }
	for _, tc := range []struct {
		name, src string
		want      State
	}{
		{"the old body", before, Old},
		{"the new body", after, New},
		{"the old body, other layout and comments", layout(before), Old},
		{"the new body, other layout and comments", layout(after), New},
		{"the old body under another name", renamed(before), Old},
		{"half of the fix", strings.Replace(before, "    int total", "    if (len < 0 || len > b->size - b->used) return -1;\n    int total", 1), Undecided},
		{"both bodies in one file", after + renamed(before), Undecided},
		{"only the unchanged function", before[strings.Index(before, "static"):], Absent},
		{"other code", "int add(int a, int b) { int c = a + b; return c * 2 + a - b; }", Absent},
		{"nothing", "", Absent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := judge(t, forms[0], "vendor/copy.c", tc.src)
			if got.State != tc.want {
				t.Fatalf("state = %s, want %s", got.State, tc.want)
			}
			if found := got.StartLine > 0 && got.EndLine >= got.StartLine && got.Function != ""; found != (tc.want != Absent) {
				t.Fatalf("a copy, and only a copy, has a place: %+v", got)
			}
		})
	}
}

func TestJudgeReadsGo(t *testing.T) {
	old := "package a\nfunc (s *Store) Get(id string) (*Item, error) {\n\tq := `select * from items where id = '` + id + `'`\n\treturn s.db.One(q)\n}\n"
	fixed := "package a\nfunc (s *Store) Get(id string) (*Item, error) {\n\tconst q = `select * from items where id = ?`\n\tif id == \"\" { return nil, ErrNotFound }\n\treturn s.db.One(q, id)\n}\n"
	f := compile(t, "store.go", old, fixed)[0]
	if f.Function != "Get" {
		t.Fatalf("function = %q", f.Function)
	}
	if a, b := judge(t, f, "x.go", old).State, judge(t, f, "x.go", fixed).State; a != Old || b != New {
		t.Fatalf("old reads %s, new reads %s", a, b)
	}
}

// A fix that only adds, or only removes, leaves one body without runs of its
// own: nothing in a copy can show it is that one.
func TestAFormThatCannotTellIsUndecided(t *testing.T) {
	f := compile(t, "a.c", before, after)[0]
	f.Gone = Runs{}
	if f.Decides() {
		t.Fatal("a form with no gone runs cannot decide")
	}
	for _, src := range []string{before, after} {
		if got := judge(t, f, "a.c", src).State; got != Undecided {
			t.Fatalf("state = %s, want undecided", got)
		}
	}
}

// A namespace or class behind a macro parses as a function that holds the whole
// file: it is not one, and the functions inside it are.
func TestABlockBehindAMacroIsNotAFunction(t *testing.T) {
	const body = "int read_header(int n) {\n\tint size = n * 2;\n\tif (size > 10) { return -1; }\n\treturn size + n;\n}\n"
	for name, src := range map[string]string{
		"namespace": "LIB_NAMESPACE_ENTER\n\nnamespace {\n" + body + "}\n\nLIB_NAMESPACE_EXIT\n",
		"class":     "class LIB_EXPORT Reader : public Base {\n" + body + "};\n",
	} {
		fns, err := Functions("a.cpp", []byte(src))
		if err != nil {
			t.Fatal(err)
		}
		if len(fns) != 1 || fns[0].Name != "read_header" {
			t.Errorf("%s: functions %+v, want read_header", name, fns)
		}
	}
	// A function a macro declares keeps its body.
	fns, err := Functions("a.c", []byte("EXT_FUNCTION(read_header)\n{\n\tint size = 2;\n\tif (size > 10) { return -1; }\n\treturn size;\n}\n"))
	if err != nil || len(fns) != 1 {
		t.Errorf("macro function: %+v, %v", fns, err)
	}
}

func TestCombine(t *testing.T) {
	for _, tc := range []struct {
		states []State
		want   State
	}{
		{nil, Absent},
		{[]State{Absent, Absent}, Absent},
		{[]State{Absent, New}, New},
		{[]State{New, Undecided}, Undecided},
		{[]State{Old, Undecided}, Old},
		{[]State{Old, New}, Mixed},
		{[]State{New, Mixed}, Mixed},
	} {
		if got := Combine(tc.states); got != tc.want {
			t.Errorf("Combine(%v) = %s, want %s", tc.states, got, tc.want)
		}
	}
}

// Forms are stored and read by other releases: the bytes for one source must
// not move without a new Format.
func TestStoredFormIsStable(t *testing.T) {
	if Format != "scanoss-forms/1" {
		t.Fatal("a new format needs its own expected bytes here")
	}
	src := func(op string) string { return "int f(int a, int b) { return a " + op + " b * 2 ; }" }
	f := compile(t, "f.c", src("+"), src("-"))[0]
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	const want = `{"function":"f","file":"f.c","common":[9,"tyb1ALFIrScdFvxNBQBOe9RPiI48BSTT4Y7t2spujN/LsvX2"],"gone":[5,"jz2nBL3alB1e++42L3B0PWkPjlY"],"came":[5,"WSCiBBPREgscryN3TCY0ziDxXfI"]}`
	if string(raw) != want {
		t.Fatalf("stored form moved:\n got %s\nwant %s", raw, want)
	}
	var back Form
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.Common.Count != f.Common.Count || !slices.Equal(back.Gone.Hashes, f.Gone.Hashes) || !slices.Equal(back.Came.Hashes, f.Came.Hashes) {
		t.Fatalf("read back %+v, wrote %+v", back, f)
	}
}

func TestRunsRefusesWhatCompileCannotWrite(t *testing.T) {
	for _, raw := range []string{`[1,""]`, `[0,"AQAAAA"]`, `[2,"AgAAAAEAAAA"]`, `[1,"AQ"]`, `[1,"*"]`, `{}`} {
		var r Runs
		if err := json.Unmarshal([]byte(raw), &r); err == nil {
			t.Errorf("%s was accepted as %+v", raw, r)
		}
	}
}

func TestLargeFunctionsAreSampled(t *testing.T) {
	body := func(k string) string {
		var b strings.Builder
		b.WriteString("int big(int *v) {\n")
		for i := range 400 {
			b.WriteString("  v[" + strings.Repeat("1", i%7+1) + "] += " + k + strings.Repeat("a", i%50+1) + "(v, " + strings.Repeat("2", i%11+1) + ");\n")
		}
		return b.String() + "}\n"
	}
	f := compile(t, "big.c", body("old_"), body("new_"))[0]
	if len(f.Gone.Hashes) != maxDistinct || f.Gone.Count <= maxDistinct {
		t.Fatalf("gone keeps %d of %d", len(f.Gone.Hashes), f.Gone.Count)
	}
	if a, b := judge(t, f, "big.c", body("old_")).State, judge(t, f, "big.c", body("new_")).State; a != Old || b != New {
		t.Fatalf("old reads %s, new reads %s", a, b)
	}
}

func TestOtherLanguagesAreRefused(t *testing.T) {
	if _, err := Functions("a.php", nil); !errors.Is(err, ErrLanguage) || Supported("a.php") {
		t.Fatalf("err = %v", err)
	}
	if !Supported("A.CPP") {
		t.Fatal("the extension is read without case")
	}
}

func FuzzFunctions(f *testing.F) {
	for _, s := range []string{before, after, `"open`, "/* open", "'", "int f(){\"\\", "a<<=b"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, src []byte) {
		for _, tok := range tokens(src) {
			if len(tok) == 0 {
				t.Fatal("empty token")
			}
		}
		if _, err := Functions("a.c", src); err != nil {
			t.Fatal(err)
		}
	})
}

func TestReadFile(t *testing.T) {
	good := File{Format: Format, ID: "CVE-2026-1", Purl: "pkg:github/acme/block", FixCommits: []string{"acme/block@abc"}, Forms: compile(t, "a.c", before, after)}
	read := func(f File) error {
		raw, err := json.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		_, err = ReadFile(raw)
		return err
	}
	if err := read(good); err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*File){
		"other format":             func(f *File) { f.Format = "scanoss-forms/0" },
		"no id":                    func(f *File) { f.ID = "" },
		"no forms and no reason":   func(f *File) { f.Forms = nil },
		"forms and a reason":       func(f *File) { f.None = "no_function" },
		"a language it can't read": func(f *File) { f.Forms = []Form{{Function: "f", File: "a.php"}} },
	} {
		f := good
		change(&f)
		if read(f) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ReadFile([]byte("{")); err == nil {
		t.Error("truncated JSON accepted")
	}
}
