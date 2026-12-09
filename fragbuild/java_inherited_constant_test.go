// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/callgraph"
)

// A bare name a class uses as an argument resolves to a static final String
// its source superclasses declare, nearest first, as javac inlines it; a
// field the class declares itself shadows the inherited one.
func TestJavaInheritedConstantResolvesAsArgument(t *testing.T) {
	const child = `package demo;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
%s
public class Child extends %s {
    %s
    public SecretKey key(byte[] b) { return new SecretKeySpec(b, KEY_ALG); }
}
`
	cases := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{
			name: "same package",
			files: map[string]string{
				"demo/Base.java":  "package demo;\npublic class Base {\n    protected static final String KEY_ALG = \"AES\";\n}\n",
				"demo/Child.java": fmt.Sprintf(child, "", "Base", ""),
			},
			want: `"AES"`,
		},
		{
			name: "imported superclass",
			files: map[string]string{
				"lib/Base.java":   "package lib;\npublic class Base {\n    protected static final String KEY_ALG = \"AES\";\n}\n",
				"demo/Child.java": fmt.Sprintf(child, "import lib.Base;", "Base", ""),
			},
			want: `"AES"`,
		},
		{
			name: "grandparent",
			files: map[string]string{
				"lib/Root.java":   "package lib;\npublic class Root {\n    protected static final String KEY_ALG = \"AES\";\n}\n",
				"demo/Base.java":  "package demo;\npublic class Base extends lib.Root {}\n",
				"demo/Child.java": fmt.Sprintf(child, "", "Base", ""),
			},
			want: `"AES"`,
		},
		{
			name: "nearest supertype wins",
			files: map[string]string{
				"lib/Root.java":   "package lib;\npublic class Root {\n    protected static final String KEY_ALG = \"DES\";\n}\n",
				"demo/Base.java":  "package demo;\npublic class Base extends lib.Root {\n    protected static final String KEY_ALG = \"AES\";\n}\n",
				"demo/Child.java": fmt.Sprintf(child, "", "Base", ""),
			},
			want: `"AES"`,
		},
		{
			name: "own field shadows",
			files: map[string]string{
				"demo/Base.java":  "package demo;\npublic class Base {\n    protected static final String KEY_ALG = \"DES\";\n}\n",
				"demo/Child.java": fmt.Sprintf(child, "", "Base", `private static final String KEY_ALG = "AES";`),
			},
			want: `"AES"`,
		},
		{
			name: "private superclass constant is not inherited",
			files: map[string]string{
				"demo/Base.java": "package demo;\npublic class Base {\n    private static final String KEY_ALG = \"DES\";\n}\n",
				"demo/Outer.java": `package demo;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
public class Outer {
    static final String KEY_ALG = "AES";
    static class Child extends Base {
        public SecretKey key(byte[] b) { return new SecretKeySpec(b, KEY_ALG); }
    }
}
`,
			},
			want: `"AES"`,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			for rel, src := range tc.files {
				path := filepath.Join(dir, "src", "main", "java", filepath.FromSlash(rel))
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
				if call.EntryCall == nil || call.MethodName != "<init>#2" && call.MethodName != "<init>" {
					continue
				}
				if len(call.EntryCall.Parameters) != 2 {
					t.Fatalf("entry call = %+v, want two parameters", call.EntryCall)
				}
				param := call.EntryCall.Parameters[1]
				if param.ResolvedValue != tc.want {
					t.Fatalf("resolved value = %q, want %q; source nodes = %+v", param.ResolvedValue, tc.want, param.SourceNodes)
				}
				return
			}
			t.Fatalf("no SecretKeySpec constructor in the fragment: %+v", out.ExternalCalls)
		})
	}
}
