// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func buildJavaLangSources(t *testing.T, files map[string]string) *CallGraph {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := NewBuilderForEcosystem("java", NewParserForEcosystem("java")).BuildFromDirectories([]PackageDir{{Dir: dir}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	return graph
}

func javaLangCalleeKeys(t *testing.T, graph *CallGraph, caller string) []string {
	t.Helper()
	fn := graph.Functions[caller]
	if fn == nil {
		t.Fatalf("caller %s missing", caller)
	}
	var keys []string
	for _, call := range fn.Calls {
		keys = append(keys, call.Callee.String())
	}
	sort.Strings(keys)
	return keys
}

func assertJavaLangCallees(t *testing.T, graph *CallGraph, caller string, want ...string) {
	t.Helper()
	got := javaLangCalleeKeys(t, graph, caller)
	have := make(map[string]bool, len(got))
	for _, key := range got {
		have[key] = true
	}
	for _, key := range want {
		if !have[key] {
			t.Errorf("%s calls %v, want %s", caller, got, key)
		}
	}
}

// Every compilation unit imports java.lang.* implicitly (JLS 7.3), so a
// java.lang type used without an import is java.lang's, not a type of the
// file's own package.
func TestJavaLangTypesResolveWithoutImport(t *testing.T) {
	graph := buildJavaLangSources(t, map[string]string{
		"demo/Child.java": `package demo;
public class Child {
    public void check(byte[] b) {
        if (b == null) { throw new IllegalArgumentException("no key"); }
        int n = Math.max(b.length, 1);
        System.arraycopy(b, 0, b, 0, n);
        Integer.parseInt(String.valueOf(n));
    }
}
`,
	})
	assertJavaLangCallees(t, graph, "demo.(Child).check#1",
		"java.lang.(IllegalArgumentException).<init>#1",
		"java.lang.(Math).max#2",
		"java.lang.(System).arraycopy#5",
		"java.lang.(Integer).parseInt#1",
		"java.lang.(String).valueOf#1",
	)
}

// An on-demand import does not shadow java.lang: a type both would supply
// is a compile error, so in compiling code the name is java.lang's.
func TestJavaLangTypeWinsOverOnDemandImport(t *testing.T) {
	graph := buildJavaLangSources(t, map[string]string{
		"demo/Child.java": `package demo;
import java.util.*;
public class Child {
    public int check(List<Integer> b) {
        if (b == null) { throw new IllegalArgumentException("no key"); }
        return Math.max(b.size(), 1);
    }
}
`,
	})
	assertJavaLangCallees(t, graph, "demo.(Child).check#1",
		"java.lang.(IllegalArgumentException).<init>#1",
		"java.lang.(Math).max#2",
	)
}

// A type of the file's own package, declared in another file or in the same
// unit, shadows the implicit java.lang import (JLS 6.4.1).
func TestJavaSamePackageTypeShadowsJavaLang(t *testing.T) {
	graph := buildJavaLangSources(t, map[string]string{
		"demo/Math.java": `package demo;
public class Math {
    public static int max(int a, int b) { return a; }
}
`,
		"demo/Child.java": `package demo;
import java.util.*;
public class Child {
    static class IllegalArgumentException extends RuntimeException {
        IllegalArgumentException(String m) { super(m); }
    }
    public int check(byte[] b) {
        if (b == null) { throw new IllegalArgumentException("no key"); }
        return Math.max(b.length, 1);
    }
}
`,
	})
	caller := "demo.(Child).check#1"
	assertJavaLangCallees(t, graph, caller, "demo.(Math).max#2")
	for _, key := range javaLangCalleeKeys(t, graph, caller) {
		if key == "java.lang.(Math).max#2" || key == "java.lang.(IllegalArgumentException).<init>#1" {
			t.Errorf("%s calls %s; the package's own type shadows java.lang", caller, key)
		}
	}
}
