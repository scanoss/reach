// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// guardsOver lists the guards whose stretch holds the call written as name.
func guardsOver(t *testing.T, analysis *FileAnalysis, source, name string) []string {
	t.Helper()
	offset := strings.Index(source, "\t"+name+"()")
	if offset < 0 {
		if offset = strings.Index(source, " "+name+"()"); offset < 0 {
			t.Fatalf("no call to %s", name)
		}
	}
	offset++
	line := strings.Count(source[:offset], "\n") + 1
	col := offset - strings.LastIndex(source[:offset], "\n")
	out := []string{}
	for _, g := range analysis.GoGuards {
		if line < g.StartLine || line > g.EndLine || (line == g.StartLine && col < g.StartCol) || (line == g.EndLine && col >= g.EndCol) {
			continue
		}
		out = append(out, strings.TrimSpace(fmt.Sprintf("%s %v %s [%s] @%d", g.Kind, !g.Negated, g.Expression, g.Subject, g.Line)))
	}
	return out
}

func TestGoParser_Guards(t *testing.T) {
	const source = `package main

func run(cfg *config, v any) error {
	plain()
	if cfg.TLS &&
		cfg.Verify {
		inIf()
	} else if key, ok := cfg.Keys["a"]; ok {
		inElseIf()
	} else {
		inElse()
	}
	if err := check(); err != nil {
		return err
	}
	afterErrorCheck()
	switch cfg.Mode {
	case "a", "b":
		inCase()
	default:
		inDefault()
	}
	switch x := v.(type) {
	case *config:
		inType()
	}
	switch {
	case cfg.N > 3: inBare()
	}
	if !cfg.Enabled {
		log()
		return nil
	} else if cfg.N == 0 {
		panic("n")
	}
	afterExits()
	if cfg.Ready {
		log()
	} else {
		return nil
	}
	afterElseExit()
	for _, k := range cfg.List {
		if k == "" {
			continue
		}
		inLoop()
	}
	go func() {
		if cfg.Async {
			inClosure()
		}
	}()
	last()
	return nil
}
`
	analysis := parseGoFact(t, source)
	exits := []string{"after_exit false !cfg.Enabled [] @30", "after_exit false cfg.N == 0 [] @33"}
	ready := append(slices.Clone(exits), "after_exit true cfg.Ready [] @37")
	for name, want := range map[string][]string{
		"plain":           {},
		"inIf":            {"if true cfg.TLS && cfg.Verify [] @5"},
		"inElseIf":        {"else false cfg.TLS && cfg.Verify [] @5", `if true key, ok := cfg.Keys["a"]; ok [] @8`},
		"inElse":          {"else false cfg.TLS && cfg.Verify [] @5", `else false key, ok := cfg.Keys["a"]; ok [] @8`},
		"afterErrorCheck": {},
		"inCase":          {`case true "a", "b" [cfg.Mode] @18`},
		"inDefault":       {"default true  [cfg.Mode] @20"},
		"inType":          {"case true *config [v.(type)] @24"},
		"inBare":          {"case true cfg.N > 3 [] @28"},
		"afterExits":      exits,
		"afterElseExit":   ready,
		"inLoop":          append(slices.Clone(ready), `after_exit false k == "" [] @44`),
		"inClosure":       append(slices.Clone(ready), "if true cfg.Async [] @50"),
		"last":            ready,
	} {
		if got := guardsOver(t, analysis, source, name); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
	for _, g := range analysis.GoGuards {
		if g.Function != "example.com/app.run" {
			t.Fatalf("guard of %q", g.Function)
		}
	}
}

func TestGoParser_GuardTextIsBounded(t *testing.T) {
	source := "package main\n\nfunc f() {\n\tif \"" + strings.Repeat("é", 400) + "\" == s {\n\t\tg()\n\t}\n}\n"
	guards := parseGoFact(t, source).GoGuards
	if len(guards) != 1 || len([]rune(guards[0].Expression)) != goGuardMaxRunes || !strings.HasSuffix(guards[0].Expression, "…") {
		t.Fatalf("guards = %+v", guards)
	}
}

// A build-tagged variant keeps its own conditions: its calls would otherwise
// read as unconditional.
func TestGoGuardsFollowBuildVariants(t *testing.T) {
	dir := t.TempDir()
	for name, condition := range map[string]string{"sum_amd64.go": "hasAVX", "sum_arm64.go": "hasNEON"} {
		source := "package m\n\nvar " + condition + " bool\n\nfunc Sum() {\n\tif " + condition + " {\n\t\tfast()\n\t}\n}\n"
		if err := os.WriteFile(filepath.Join(dir, name), []byte(source), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	graph, err := NewBuilderForEcosystem("go", NewGoParser()).BuildFromDirectories([]PackageDir{{Dir: dir, ImportPath: "example.com/m"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	variants := 0
	for path, guards := range graph.GoGuards {
		for _, g := range guards {
			fn := graph.Functions[g.Function]
			if fn == nil || fn.FilePath != path {
				t.Errorf("guard %q of %s is keyed to %q", g.Expression, filepath.Base(path), g.Function)
				continue
			}
			variants++
		}
	}
	if variants != 2 {
		t.Errorf("%d variants kept their guard, want 2", variants)
	}
}
