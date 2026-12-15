// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/cryptoreach"
	gf "github.com/scanoss/reach/graphfrag"
)

// A fragment is stamped with the newest schema it uses a feature of: one
// that carries argument literals 1.44, any other 1.43 with no literal in it.
func TestSchemaStampFollowsArgumentLiterals(t *testing.T) {
	dir := t.TempDir()
	src := "import acme\n\nARGS = [\"-y\"]\n\ndef run():\n    acme.launch(\"x\", ARGS, {\"k\": 1})\n"
	if err := os.WriteFile(filepath.Join(dir, "app.py"), []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		on   bool
		want string
	}{{false, gf.SchemaVersion}, {true, gf.NewestSchemaVersion}} {
		parser := callgraph.NewParserForEcosystem(EcosystemPython, callgraph.WithArgumentLiterals(tc.on))
		graph, err := callgraph.NewBuilderForEcosystem(EcosystemPython, parser).
			BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: "app"}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		in := Input{Graph: graph, Ecosystem: EcosystemPython, RootModule: "app", ProjectRoot: dir}
		built, err := json.Marshal(Build(in))
		if err != nil {
			t.Fatal(err)
		}
		var compact bytes.Buffer
		if err := WriteCompact(&compact, in); err != nil {
			t.Fatal(err)
		}
		for name, data := range map[string][]byte{"Build": built, "WriteCompact": compact.Bytes()} {
			var doc struct {
				SchemaVersion string `json:"schema_version"`
			}
			if err := json.Unmarshal(data, &doc); err != nil {
				t.Fatal(err)
			}
			if doc.SchemaVersion != tc.want {
				t.Errorf("%s, argument literals %v: schema_version = %q, want %q", name, tc.on, doc.SchemaVersion, tc.want)
			}
			if has := strings.Contains(string(data), `"literal":`); has != tc.on {
				t.Errorf("%s, argument literals %v: literal field present = %v", name, tc.on, has)
			}
		}
	}
}

// A reader that knows no schema past 1.43 rejects a fragment that carries
// argument literals; a reader of this version accepts both.
func TestOlderReaderRejectsArgumentLiterals(t *testing.T) {
	stamped := gf.StampedSchemaVersion(true)
	if err := cryptoreach.ValidateSchemaVersion("graph fragment", stamped, "graph-fragment-1.43"); err == nil {
		t.Errorf("a 1.43 reader accepted %s", stamped)
	}
	for _, version := range []string{gf.StampedSchemaVersion(false), stamped} {
		if err := cryptoreach.ValidateSchemaVersion("graph fragment", version, gf.NewestSchemaVersion); err != nil {
			t.Errorf("this reader rejected %s: %v", version, err)
		}
	}
	if gf.StampedSchemaVersion(false) != "graph-fragment-1.43" {
		t.Errorf("a fragment with default options is stamped %s", gf.StampedSchemaVersion(false))
	}
}
