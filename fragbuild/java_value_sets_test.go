// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/scanoss/reach/callgraph"
)

// A crypto call whose argument the Java fold leaves a finite set (an enum
// accessor inside a concatenation whose text starts and ends with a literal)
// carries the set to the fragment and no resolved value: the text is not a
// constant.
func TestJavaValueSetReachesTheFragment(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"lib/kdf/Prf.java": `package lib.kdf;
public enum Prf {
    SHA1("HmacSHA1"), SHA256("HmacSHA256");
    private final String jca;
    Prf(String jca) { this.jca = jca; }
    public String getJca() { return jca; }
}
`,
		"lib/kdf/Kdf.java": `package lib.kdf;
import javax.crypto.SecretKeyFactory;
class Kdf {
    void derive(Prf prf) throws Exception { SecretKeyFactory.getInstance("PBKDF2With" + prf.getJca() + ""); }
}
`,
	}
	for rel, src := range files {
		path := filepath.Join(dir, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := callgraph.NewBuilderForEcosystem(EcosystemJava, callgraph.NewParserForEcosystem(EcosystemJava)).
		BuildFromDirectories([]callgraph.PackageDir{{Dir: dir}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	out := Build(Input{Graph: graph, Ecosystem: EcosystemJava, ProjectRoot: dir})
	for _, call := range out.ExternalCalls {
		if call.MethodName != "getInstance" {
			continue
		}
		if call.EntryCall == nil || len(call.EntryCall.Parameters) != 1 {
			t.Fatalf("entry call = %+v, want one parameter", call.EntryCall)
		}
		param := call.EntryCall.Parameters[0]
		if param.ResolvedValue != "" {
			t.Errorf("resolved value = %q, want none", param.ResolvedValue)
		}
		want := []string{`"PBKDF2WithHmacSHA1"`, `"PBKDF2WithHmacSHA256"`}
		if len(param.SourceNodes) != 1 || !param.SourceNodes[0].MayValuesExhaustive || !slices.Equal(param.SourceNodes[0].MayValues, want) {
			t.Fatalf("source nodes = %+v, want the exhaustive set %v", param.SourceNodes, want)
		}
		return
	}
	t.Fatal("no getInstance call in the fragment")
}
