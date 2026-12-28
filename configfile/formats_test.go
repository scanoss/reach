// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"strings"
	"testing"
)

func check(t *testing.T, got []Entry, want string) {
	t.Helper()
	if g := show(got); g != want {
		t.Fatalf("got\n%s\nwant\n%s", g, want)
	}
}

func TestUTF8BOMIsSkipped(t *testing.T) {
	bom := "\xef\xbb\xbf"
	for format, src := range map[string]string{
		FormatJSON: `{"tls": "TLSv1.3"}`,
	} {
		plain := mustParse(t, format, "f", []byte(src))
		got := mustParse(t, format, "f", []byte(bom+src))
		if len(got) == 0 || len(got) != len(plain) {
			t.Fatalf("%s: %d entries with a BOM, %d without", format, len(got), len(plain))
		}
		for i := range got {
			p, g := plain[i], got[i]
			if strings.Join(g.Path, "/") != strings.Join(p.Path, "/") || g.Value != p.Value || g.Line != p.Line || g.Offset != p.Offset+3 {
				t.Errorf("%s: with BOM %+v, without %+v", format, g, p)
			}
		}
	}
}

// showJSON renders value type, key position and value position of entries.
func showJSON(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(itoa(e.KeyLine) + ":" + itoa(e.KeyColumn) + " " + itoa(e.Line) + ":" + itoa(e.Column) + " " +
			strings.Join(e.Path, "/") + " " + e.ValueType + "=" + e.Value + "\n")
	}
	return b.String()
}

func TestJSONCPaths(t *testing.T) {
	src := "{\n" +
		"  // MCP servers\n" +
		"  \"mcpServers\": {\n" +
		"    \"my.server\": {\"command\": \"npx\", \"args\": [\"-y\", \"pkg\",], \"env\": {}},\n" +
		"    /* block */ \"other\":\n      {\"url\": \"https://h\", \"port\": 8443, \"on\": true, \"x\": null},\n" +
		"  },\n" +
		"}\n"
	got := mustParse(t, FormatJSON, ".mcp.json", []byte(src))
	want := `0:0 1:1  object=
3:3 3:17 mcpServers object=
4:5 4:18 mcpServers/my.server object=
4:19 4:31 mcpServers/my.server/command string=npx
4:37 4:45 mcpServers/my.server/args array=
0:0 4:47 mcpServers/my.server/args/0 string=-y
0:0 4:53 mcpServers/my.server/args/1 string=pkg
4:61 4:68 mcpServers/my.server/env object=
5:17 6:7 mcpServers/other object=
6:8 6:16 mcpServers/other/url string=https://h
6:28 6:36 mcpServers/other/port number=8443
6:42 6:48 mcpServers/other/on bool=true
6:54 6:59 mcpServers/other/x null=null
`
	if g := showJSON(got); g != want {
		t.Fatalf("got\n%s\nwant\n%s", g, want)
	}
	for _, e := range got {
		if e.ValueType == ValueTypeString && !strings.HasPrefix(src[e.Offset:], e.Value) {
			t.Errorf("offset %d of %v points at %q", e.Offset, e.Path, src[e.Offset:e.Offset+5])
		}
	}
}

// What a consumer needs to tell apart, each from a case that used to merge.
func TestJSONTellsApartWhatAFlatPathCannot(t *testing.T) {
	valueTypes := func(src string) string {
		var b []string
		for _, e := range mustParse(t, FormatJSON, "x.json", []byte(src)) {
			b = append(b, strings.Join(e.Path, "/")+":"+e.ValueType+"="+e.Value)
		}
		return strings.Join(b, " ")
	}
	for src, want := range map[string]string{
		`{"c": 42}`:              ":object= c:number=42",
		`{"c": "42"}`:            ":object= c:string=42",
		`{"c": null}`:            ":object= c:null=null",
		`{"c": "null"}`:          ":object= c:string=null",
		`{"c": {}}`:              ":object= c:object=",
		`{"c": "{}"}`:            ":object= c:string={}",
		`{"s": [{"a": 1}]}`:      ":object= s:array= s/0:object= s/0/a:number=1",
		`{"s": {"0": {"a": 1}}}`: ":object= s:object= s/0:object= s/0/a:number=1",
		// A duplicated key is two objects, each before what it holds.
		`{"d": {"a": 1}, "d": {"b": 2}}`: ":object= d:object= d/a:number=1 d:object= d/b:number=2",
	} {
		if got := valueTypes(src); got != want {
			t.Errorf("%s:\n got  %s\n want %s", src, got, want)
		}
	}
}

func TestBrokenJSONIsAnErrorAndAScanWarning(t *testing.T) {
	for _, src := range []string{`{"a": 1, "b": [2, }`, `{"a": 1} {"extra": 1}`, `{"a": `} {
		if out, err := Parse(FormatJSON, "x.json", []byte(src)); err == nil || out != nil {
			t.Errorf("%s: entries %v, err %v", src, out, err)
		}
	}
	dir := t.TempDir()
	write(t, dir, "bad.json", `{"first": {"command": "x"}, "second": {`)
	entries, warnings, err := Scan(dir, Options{Patterns: []Pattern{{Glob: "**/*.json", Format: FormatJSON}}})
	if err != nil || len(entries) != 0 || len(warnings) != 1 || warnings[0].File != "bad.json" {
		t.Errorf("entries %v, warnings %v, err %v", entries, warnings, err)
	}
}

func TestGlobs(t *testing.T) {
	for _, c := range []struct {
		glob, rel string
		want      bool
	}{
		{"**/openssl*.cnf", "openssl.cnf", true},
		{"**/openssl*.cnf", "etc/ssl/openssl-fips.cnf", true},
		{"**/.vscode/settings.json", ".vscode/settings.json", true},
		{"**/.vscode/settings.json", "a/.vscode/settings.json", true},
		{"**/.vscode/settings.json", "settings.json", false},
		{"etc/*.conf", "etc/a/b.conf", false},
		{"**", "any/file", true},
	} {
		if got := MatchGlob(c.glob, c.rel); got != c.want {
			t.Errorf("MatchGlob(%q, %q) = %v", c.glob, c.rel, got)
		}
	}
}

// Deep nesting is refused: each entry copies its path, so it would grow
// quadratically with the file.
func TestDeepNestingIsRefused(t *testing.T) {
	for format, body := range map[string]string{
		FormatJSON: strings.Repeat("[", 5000) + strings.Repeat("]", 5000),
	} {
		if entries, err := Parse(format, "x", []byte(body)); err == nil {
			t.Errorf("%s: read %d entries, want an error", format, len(entries))
		}
	}
	if _, err := Parse(FormatJSON, "x", []byte(strings.Repeat("[", 60)+strings.Repeat("]", 60))); err != nil {
		t.Errorf("60 levels: %v", err)
	}
}

// A file with more entries than any configuration has is refused before its
// copied paths can outgrow memory.
func TestTooManyEntriesIsRefused(t *testing.T) {
	for format, body := range map[string]string{
		FormatJSON: "[" + strings.Repeat("1,", maxEntries) + "1]",
	} {
		if entries, err := Parse(format, "x", []byte(body)); err == nil {
			t.Errorf("%s: read %d entries, want an error", format, len(entries))
		}
	}
}

// A comma with no value before it, or a comment left open, is broken JSON.
func TestJSONCRefusesWhatIsNotTrailing(t *testing.T) {
	for _, src := range []string{`[,]`, `{,}`, `[1,,]`, `{"a": 1} /* open`} {
		if out, err := Parse(FormatJSON, "x.json", []byte(src)); err == nil {
			t.Errorf("%s: read %d entries, want an error", src, len(out))
		}
	}
	if _, err := Parse(FormatJSON, "x.json", []byte(`{"a": [1, 2,], /* c */ "b": 3,}`)); err != nil {
		t.Errorf("trailing commas: %v", err)
	}
}

// A file that sets nothing, as a JSONC file commented out, is not broken.
func TestJSONWithNothingSetHasNoEntries(t *testing.T) {
	for _, src := range []string{"", "  \n", "// all commented out\n", "/* {\"a\": 1} */"} {
		if out, err := Parse(FormatJSON, "x.json", []byte(src)); err != nil || len(out) != 0 {
			t.Errorf("%q: %d entries, err %v", src, len(out), err)
		}
	}
}
