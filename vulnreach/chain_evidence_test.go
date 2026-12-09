// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"strings"
	"testing"

	gf "github.com/scanoss/reach/graphfrag"
)

// A chain frame carries the call that leaves it (the call into the next
// frame): its line in the frame's file, its arguments, and the first
// argument's expression and value, as the crypto chains do. A card condition
// judged on that call is attached to the frame that makes it.

// chainTo returns the first chain of v whose frames are exactly functions.
func chainTo(t *testing.T, v AdvisoryVerdict, functions ...string) Chain {
	t.Helper()
	for _, c := range v.CallChains {
		if len(c.Frames) != len(functions) {
			continue
		}
		same := true
		for i, f := range c.Frames {
			same = same && f.Function == functions[i]
		}
		if same {
			return c
		}
	}
	t.Fatalf("no chain %v in %+v", functions, v.CallChains)
	return Chain{}
}

func TestChainFramesCarryTheOutgoingCall(t *testing.T) {
	v := only(t, mustAnalyze(t, yamlInput([]*Card{yamlCard(unsafeLoaderCondition())},
		loadCall(opaque(0, "stream"), keyword(1, "Loader", "yaml.FullLoader")))))
	if v.Verdict != Reachable {
		t.Fatalf("verdict = %+v", v)
	}
	c := chainTo(t, v, "app.main.run", fnLoad, fnMake)

	app := c.Frames[0]
	if app.CallSiteLine != 12 || app.ArgumentExpression != "stream" || app.ResolvedValue != "" {
		t.Errorf("app frame call = line %d, %q = %q", app.CallSiteLine, app.ArgumentExpression, app.ResolvedValue)
	}
	if len(app.Parameters) != 2 || app.Parameters[1].Keyword != "Loader" || app.Parameters[1].ResolvedValue != "yaml.FullLoader" {
		t.Errorf("app frame parameters = %+v", app.Parameters)
	}
	if len(app.Conditions) != 1 {
		t.Fatalf("app frame conditions = %+v", app.Conditions)
	}
	chip := app.Conditions[0]
	if chip.Kind != KindArgValue || chip.Value != "yaml.FullLoader" || chip.Outcome != Met ||
		chip.ArgumentExpression != "yaml.FullLoader" || v.Conditions[chip.Condition].Kind != KindArgValue {
		t.Errorf("app frame condition = %+v (conditions %+v)", chip, v.Conditions)
	}

	load := c.Frames[1]
	if load.CallSiteLine != 75 || load.ArgumentExpression != "node" || len(load.Conditions) != 0 {
		t.Errorf("yaml.load frame = %+v", load)
	}
	last := c.Frames[2]
	if last.CallSiteLine != 0 || last.Parameters != nil || last.ArgumentExpression != "" {
		t.Errorf("the target frame makes no call on the chain: %+v", last)
	}

	// The arg_value result lists the call sites it read, and where.
	var sites []ConditionSite
	for _, r := range v.Conditions {
		if r.Kind == KindArgValue {
			sites = r.Sites
		}
	}
	if len(sites) != 1 || sites[0].Function != "app.main.run" || sites[0].Line != 12 || sites[0].Value != "yaml.FullLoader" || sites[0].Outcome != Met {
		t.Errorf("sites = %+v", sites)
	}
}

// A condition judged inside a dependency (full_load passes FullLoader to
// yaml.load) is attached to the dependency's frame.
func TestChainConditionOnADependencyFrame(t *testing.T) {
	idx := 1
	cond := &Condition{ArgValue: &ArgValue{Target: fnLoad, Index: &idx, Keyword: "Loader", In: []string{"FullLoader"}, IfAbsent: Met}}
	v := only(t, mustAnalyze(t, yamlInput([]*Card{yamlCard(cond)},
		appCall{caller: "app.main.run", target: fnFullLoad, line: 8, args: []gf.Parameter{opaque(0, "stream")}})))
	if v.Verdict != Reachable {
		t.Fatalf("verdict = %+v", v)
	}
	c := chainTo(t, v, "app.main.run", fnFullLoad, fnLoad, fnMake)
	full := c.Frames[1]
	if full.CallSiteLine != 102 || len(full.Conditions) != 1 || full.Conditions[0].Value != "FullLoader" || full.Conditions[0].Outcome != Met {
		t.Errorf("full_load frame = %+v", full)
	}
	if len(c.Frames[0].Conditions) != 0 {
		t.Errorf("the application's call passes no Loader: %+v", c.Frames[0].Conditions)
	}
}

// Go, from source: every frame but the last names the call it makes, the
// arguments' values, and an excerpt centered on that call once the sources
// are attached.
func TestChainFramesGoSource(t *testing.T) {
	lib := map[string]string{"lib.go": `package lib

func Parse(token string, alg string) error {
	return verify(token)
}

func verify(token string) error { return nil }
`}
	app := map[string]string{"main.go": `package main

import "example.com/lib"

func main() {
	check("abc")
}

func check(t string) {
	_ = lib.Parse(t, "HS256")
}
`}
	v, dirs := goSourceVerdictDirs(t, lib, app, goLibModule+".verify")
	if v.Verdict != Reachable {
		t.Fatalf("verdict %s (%s)", v.Verdict, v.Reason)
	}
	// The application's fragment keeps only its calls into dependencies: the
	// chain starts at the function that makes one.
	c := chainTo(t, v, goAppModule+".check", goLibModule+".Parse", goLibModule+".verify")
	wantLines := []int{10, 4, 0}
	for i, f := range c.Frames {
		if f.CallSiteLine != wantLines[i] {
			t.Errorf("frame %d %s call_site_line = %d, want %d", i, f.Function, f.CallSiteLine, wantLines[i])
		}
	}
	check := c.Frames[0]
	if len(check.Parameters) != 2 || check.Parameters[1].ArgumentExpression != `"HS256"` || check.ArgumentExpression != "t" {
		t.Errorf("check frame = %+v", check)
	}

	AttachExcerpts([]AdvisoryVerdict{v}, dirs)
	for i, f := range c.Frames {
		if f.Excerpt == nil {
			t.Fatalf("frame %d %s: no excerpt (%s)", i, f.Function, f.ExcerptUnavailable)
		}
		focus := f.Excerpt.Lines[f.Excerpt.FocusLine-f.Excerpt.StartLine]
		switch i {
		case 0:
			if !strings.Contains(focus, `lib.Parse(t, "HS256")`) {
				t.Errorf("check excerpt focus = %q", focus)
			}
		case 2:
			if f.Excerpt.FocusLine != f.Line {
				t.Errorf("the target frame's excerpt is centered on its declaration: %+v", f.Excerpt)
			}
		}
	}
	// A component with no local source says so.
	bare := Chain{Frames: []Frame{{Component: c.Frames[0].Component, Function: c.Frames[0].Function, File: c.Frames[0].File, Line: c.Frames[0].Line}}}
	AttachExcerpts([]AdvisoryVerdict{{CallChains: []Chain{bare}}}, func(string) string { return "" })
	if f := bare.Frames[0]; f.Excerpt != nil || f.ExcerptUnavailable != gf.ExcerptNoSource {
		t.Errorf("no source: %+v", f)
	}
}

// npm: the express -> body-parser -> qs chain names each call, and every
// frame's excerpt is cut from the installed packages.
func TestChainFramesNodeTransitive(t *testing.T) {
	t.Parallel()
	v, appDir := npmTransitiveVerdictDir(t, `const express = require('express');
const app = express();
app.use(express.urlencoded({ extended: true }));
app.post('/profile', (req, res) => res.json(req.body));
app.listen(3000);
`)
	if v.Verdict != Reachable {
		t.Fatalf("verdict %q (%s)", v.Verdict, v.Reason)
	}
	var chain *Chain
	for i := range v.CallChains {
		if v.CallChains[i].Frames[0].Function == "app/index.<module>" {
			chain = &v.CallChains[i]
			break
		}
	}
	if chain == nil {
		t.Fatalf("no chain from index.js: %+v", v.CallChains)
	}
	for i, f := range chain.Frames[:len(chain.Frames)-1] {
		if f.CallSiteLine == 0 {
			t.Errorf("frame %d %s has no call_site_line", i, f.Function)
		}
	}
	if first := chain.Frames[0]; first.CallSiteLine != 3 || !strings.Contains(first.ArgumentExpression, "extended") {
		t.Errorf("index.js frame = %+v", first)
	}
	dirs := func(component string) string {
		switch {
		case strings.HasPrefix(component, npmExpress.Purl+"@"):
			return filepath.Join(appDir, "node_modules", "express")
		case strings.HasPrefix(component, npmBodyParser.Purl+"@"):
			return filepath.Join(appDir, "node_modules", "body-parser")
		case strings.HasPrefix(component, npmQs.Purl+"@"):
			return filepath.Join(appDir, "node_modules", "qs")
		}
		return appDir
	}
	AttachExcerpts([]AdvisoryVerdict{v}, dirs)
	for i, f := range chain.Frames {
		if f.Excerpt == nil {
			t.Errorf("frame %d %s (%s) has no excerpt: %s", i, f.Function, f.File, f.ExcerptUnavailable)
		}
	}
	if focus := chain.Frames[0].Excerpt; focus != nil && !strings.Contains(focus.Lines[focus.FocusLine-focus.StartLine], "express.urlencoded") {
		t.Errorf("index.js excerpt = %+v", focus)
	}
}

// goSourceVerdictDirs is goSourceVerdict that also says where each
// component's source is.
func goSourceVerdictDirs(t *testing.T, lib, app map[string]string, target string) (AdvisoryVerdict, func(string) string) {
	t.Helper()
	root := t.TempDir()
	v := goSourceVerdictAt(t, root, lib, app, target)
	return v, func(component string) string {
		if strings.HasPrefix(component, goLibKey.Purl+"@") {
			return filepath.Join(root, "lib")
		}
		return filepath.Join(root, "app")
	}
}

// A graph mined from a dependency's archive names its files as the archive lays them
// out; the installed copy is found by the longest suffix of the path, when the frame's
// function is declared on its line there.
func TestAttachExcerptsArchiveLayout(t *testing.T) {
	site := t.TempDir()
	writeGoTree(t, site, map[string]string{"yaml/__init__.py": "import os\ndef load(stream, Loader=None):\n    return stream\n"})
	frame := func(file string, line int) Frame {
		return Frame{Component: "pkg:pypi/pyyaml@5.3.1", Function: "yaml.load", Name: "yaml.load", File: file, Line: line}
	}
	chain := Chain{Frames: []Frame{
		frame("lib/yaml/__init__.py", 2), // the sdist's layout
		frame("yaml/__init__.py", 2),     // as installed
		frame("lib/yaml/__init__.py", 1), // another variant: load is not on line 1 here
		frame("../../outside/yaml/__init__.py", 2),
	}}
	AttachExcerpts([]AdvisoryVerdict{{CallChains: []Chain{chain}}}, func(string) string { return site })
	for i, want := range []bool{true, true, false, false} {
		f := chain.Frames[i]
		if (f.Excerpt != nil) != want {
			t.Errorf("frame %d (%s line %d): excerpt %+v, unavailable %q", i, f.File, f.Line, f.Excerpt, f.ExcerptUnavailable)
		}
		if !want && f.ExcerptUnavailable != gf.ExcerptNoSource {
			t.Errorf("frame %d: unavailable %q, want no_source", i, f.ExcerptUnavailable)
		}
	}
}

func TestShortName(t *testing.T) {
	for name, want := range map[string]string{
		"yaml.load": "load", "github.com/golang-jwt/jwt/v5.*Parser.ParseUnverified": "ParseUnverified",
		"yaml.constructor.(FullConstructor).construct_python_object": "construct_python_object",
		"app/index.<module>": "", "body-parser/lib/types/urlencoded.queryparse@146:10": "", "main": "main",
	} {
		if got := shortName(name); got != want {
			t.Errorf("shortName(%q) = %q, want %q", name, got, want)
		}
	}
}
