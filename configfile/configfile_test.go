// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package configfile

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func write(t *testing.T, dir, rel, body string) {
	t.Helper()
	path := filepath.Join(dir, rel)
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

// show renders entries one per line for comparison.
func show(entries []Entry) string {
	var b strings.Builder
	for _, e := range entries {
		b.WriteString(e.File + ":" + itoa(e.Line) + ":" + itoa(e.Column) + " " + strings.Join(e.Path, "/") + "=" + e.Value + "\n")
	}
	return b.String()
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestOpenSSLSyntax(t *testing.T) {
	got := show(mustParse(t, FormatOpenSSL, "openssl.cnf", []byte("\xef\xbb\xbf"+`openssl_conf = init  # root
.include /etc/ssl/openssl.cnf.d
[ init ]
ssl_conf = ssl_sect
[ssl_sect]
Groups = "X25519MLKEM768:X25519"
CipherString = DEFAULT:\
  @SECLEVEL=2
Options = a\#b
`)))
	want := `openssl.cnf:1:19 openssl_conf=init
openssl.cnf:2:10 .include=/etc/ssl/openssl.cnf.d
openssl.cnf:4:12 init/ssl_conf=ssl_sect
openssl.cnf:6:11 ssl_sect/Groups=X25519MLKEM768:X25519
openssl.cnf:7:16 ssl_sect/CipherString=DEFAULT:  @SECLEVEL=2
openssl.cnf:9:11 ssl_sect/Options=a\#b
`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestPostgreSQLSyntax(t *testing.T) {
	got := show(mustParse(t, FormatPostgreSQL, "postgresql.conf", []byte(`ssl = on
ssl_groups = 'X25519MLKEM768:X25519'	# PG 18
ssl_min_protocol_version 'TLSv1.2'
password_encryption = 'it''s#x'
include_dir 'conf.d'
`)))
	want := `postgresql.conf:1:7 ssl=on
postgresql.conf:2:15 ssl_groups=X25519MLKEM768:X25519
postgresql.conf:3:27 ssl_min_protocol_version=TLSv1.2
postgresql.conf:4:24 password_encryption=it's#x
postgresql.conf:5:14 include_dir=conf.d
`
	if got != want {
		t.Fatalf("got\n%s\nwant\n%s", got, want)
	}
}

func TestScanSkipsWhatItCannotReadAndKeepsGoing(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "etc/app/tls.json", `{"groups": "X25519"}`)
	write(t, dir, "big/tls.json", `{"pad": "`+strings.Repeat("#", 2048)+`"}`)
	write(t, dir, "locked/tls.json", "{}")
	if err := os.Chmod(filepath.Join(dir, "locked/tls.json"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(filepath.Join(dir, "locked/tls.json"), 0o600) })
	if err := os.Symlink("/nonexistent/x.json", filepath.Join(dir, "dangling.json")); err != nil {
		t.Fatal(err)
	}
	entries, warnings, err := Scan(dir, Options{MaxBytes: 1024, Patterns: testPatterns})
	if err != nil {
		t.Fatal(err)
	}
	if show(entries) != "etc/app/tls.json:1:1 =\netc/app/tls.json:1:13 groups=X25519\n" {
		t.Errorf("entries:\n%s", show(entries))
	}
	var files []string
	for _, w := range warnings {
		files = append(files, w.File)
	}
	if strings.Join(files, ",") != "big/tls.json,locked/tls.json" {
		t.Errorf("warnings %v", warnings)
	}
}

type skipDir string

func (s skipDir) ShouldSkip(path string, isDir bool) bool {
	return isDir && filepath.Base(path) == string(s)
}

func TestScanHonoursTheSkipMatcher(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "node_modules/x/tls.json", `{"groups": "X25519"}`)
	write(t, dir, "tls.json", `{"groups": "P-256"}`)
	entries, _, err := Scan(dir, Options{Skip: skipDir("node_modules"), Patterns: testPatterns})
	if err != nil {
		t.Fatal(err)
	}
	if show(entries) != "tls.json:1:1 =\ntls.json:1:13 groups=P-256\n" {
		t.Errorf("entries:\n%s", show(entries))
	}
}

func TestASniffMissTriesTheNextPattern(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "a.json", `{"groups": "X25519"}`)
	write(t, dir, "b.json", `{"other": 1}`)
	write(t, dir, "c.json", `{"other": 2}`)
	patterns := []Pattern{
		{Glob: "**/*.json", Format: FormatJSON, Sniff: "groups"},
		{Glob: "**/b.json", Format: FormatJSON},
	}
	entries, _, err := Scan(dir, Options{Patterns: patterns})
	if err != nil {
		t.Fatal(err)
	}
	want := "a.json:1:1 =\na.json:1:13 groups=X25519\nb.json:1:1 =\nb.json:1:11 other=1\n"
	if show(entries) != want {
		t.Errorf("entries:\n%s", show(entries))
	}
}

var testPatterns = []Pattern{
	{Glob: "**/*.json", Format: FormatJSON},
}

func mustParse(t *testing.T, format, rel string, data []byte) []Entry {
	t.Helper()
	out, err := Parse(format, rel, data)
	if err != nil {
		t.Fatalf("Parse %s: %v", rel, err)
	}
	return out
}

// A root reached through a link is read; links inside it are not.
func TestScanFollowsALinkedRootOnly(t *testing.T) {
	dir, outside := t.TempDir(), t.TempDir()
	write(t, dir, "tls.json", `{"groups": "X25519"}`)
	write(t, outside, "tls.json", `{"groups": "P-256"}`)
	link := filepath.Join(t.TempDir(), "root")
	if err := os.Symlink(dir, link); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(outside, filepath.Join(dir, "out")); err != nil {
		t.Fatal(err)
	}
	entries, _, err := Scan(link, Options{Patterns: testPatterns})
	if err != nil {
		t.Fatal(err)
	}
	if show(entries) != "tls.json:1:1 =\ntls.json:1:13 groups=X25519\n" {
		t.Errorf("entries:\n%s", show(entries))
	}
}

// A file too large to sniff is not a candidate, so it is no warning either.
func TestASniffCandidateTooLargeIsNoWarning(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "big.json", `{"pad": "`+strings.Repeat("#", 2048)+`"}`)
	_, warnings, err := Scan(dir, Options{MaxBytes: 1024, Patterns: []Pattern{{Glob: "**/*.json", Format: FormatJSON, Sniff: "groups"}}})
	if err != nil || len(warnings) != 0 {
		t.Errorf("warnings %v, err %v", warnings, err)
	}
}
