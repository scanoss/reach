// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The npm transitive end-to-end tests build express 4.17.1, body-parser
// 1.19.0 and qs 6.7.0 from their published sources (testdata/npm-transitive,
// MIT, lib/ and the entry modules only), each as its own project the way the
// client's reach command does, and read GHSA-hrpp-h998-j3pp (qs.parse) for an
// application that only requires express. express hands body-parser's
// parsers out as its own (`exports.urlencoded = bodyParser.urlencoded`),
// body-parser defines them as getters a factory builds and loads the parser
// module through a cache, and the urlencoded parser reaches qs.parse through
// another cache. Reach read qs `unreachable` for every such application:
// none of those links was in the graph, and a call the graph could not
// follow was dropped instead of read as unknown.

var (
	npmExpress    = ComponentKey{Purl: "pkg:npm/express", Version: "4.17.1"}
	npmBodyParser = ComponentKey{Purl: "pkg:npm/body-parser", Version: "1.19.0"}
	npmQs         = ComponentKey{Purl: "pkg:npm/qs", Version: "6.7.0"}
)

// npmTransitiveVerdict installs the three packages under an application
// whose index.js is app and returns the GHSA-hrpp-h998-j3pp verdict.
// direct lists the packages the application declares itself.
func npmTransitiveVerdict(t *testing.T, app string, direct ...string) AdvisoryVerdict {
	t.Helper()
	v, _ := npmTransitiveVerdictDir(t, app, direct...)
	return v
}

// npmTransitiveVerdictDir is npmTransitiveVerdict that also returns the
// application's directory, which holds the packages under node_modules.
func npmTransitiveVerdictDir(t *testing.T, app string, direct ...string) (AdvisoryVerdict, string) {
	t.Helper()
	appDir := t.TempDir()
	packages := map[ComponentKey]string{npmExpress: "express", npmBodyParser: "body-parser", npmQs: "qs"}
	for _, name := range packages {
		copyTree(t, filepath.Join("testdata", "npm-transitive", name), filepath.Join(appDir, "node_modules", name))
	}
	declared := map[string]bool{"express": true}
	for _, d := range direct {
		declared[d] = true
	}
	var deps []string
	for name := range declared {
		deps = append(deps, `"`+name+`": "*"`)
	}
	writeGoTree(t, appDir, map[string]string{
		"package.json": `{"name": "app", "version": "1.0.0", "dependencies": {` + strings.Join(deps, ", ") + `}}`,
		"index.js":     app,
	})
	fragments := map[ComponentKey]Fragment{}
	for key, name := range packages {
		dir := filepath.Join(appDir, "node_modules", name)
		export := fragbuild.Build(fragbuild.Input{
			Graph:     buildNodeGraph(t, dir, name),
			Ecosystem: fragbuild.EcosystemNode, RootModule: name, ProjectRoot: dir,
		})
		fragments[key] = export.ToFragment(key)
	}
	appExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildNodeGraph(t, appDir, "app"),
		Ecosystem: fragbuild.EcosystemNode, RootModule: "app", ProjectRoot: appDir,
	})
	card := &Card{
		RuleID: RuleIDPrefix + "GHSA-hrpp-h998-j3pp", Advisory: "GHSA-hrpp-h998-j3pp", PURL: npmQs.Purl,
		Affected: affected.Affected{Ranges: []affected.Range{{Type: affected.TypeSemver, Events: []affected.Event{{Introduced: "6.7.0"}, {Fixed: "6.7.3"}}}}},
		Targets:  []Target{{Function: "qs/lib/parse.exports", Role: RoleTrigger}},
	}
	return only(t, mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{
			{Purl: npmExpress.Purl, Version: npmExpress.Version, Direct: true, Requires: []string{npmBodyParser.Purl, npmQs.Purl}},
			{Purl: npmBodyParser.Purl, Version: npmBodyParser.Version, Direct: declared["body-parser"], Requires: []string{npmQs.Purl}},
			{Purl: npmQs.Purl, Version: npmQs.Version},
		},
		Fragments: fragments,
		CallSites: &appExport,
		Cards:     &CardSet{Cards: []*Card{card}},
	})), appDir
}

func copyTree(t *testing.T, from, to string) {
	t.Helper()
	err := filepath.Walk(from, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(from, path)
		if info.IsDir() {
			return os.MkdirAll(filepath.Join(to, rel), 0o755)
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(to, rel), data, 0o600)
	})
	if err != nil {
		t.Fatal(err)
	}
}

// chainThrough reports whether a chain of v passes the functions in order.
func chainThrough(v AdvisoryVerdict, functions ...string) bool {
	for _, c := range v.CallChains {
		at := 0
		for _, f := range c.Frames {
			if at < len(functions) && f.Function == functions[at] {
				at++
			}
		}
		if at == len(functions) {
			return true
		}
	}
	return false
}

// express.urlencoded({ extended: true }) is body-parser's urlencoded parser,
// whose extended query parser calls qs.parse.
func TestNodeTransitiveExpressUrlencodedReachesQs(t *testing.T) {
	t.Parallel()
	v := npmTransitiveVerdict(t, `const express = require('express');
const app = express();
app.use(express.urlencoded({ extended: true }));
app.post('/profile', (req, res) => res.json(req.body));
app.listen(3000);
`)
	if v.Verdict != Reachable {
		t.Fatalf("verdict %q (%s), want reachable", v.Verdict, v.Reason)
	}
	if !chainThrough(v, "app/index.<module>", "body-parser/lib/types/urlencoded.urlencoded",
		"body-parser/lib/types/urlencoded.extendedparser", "body-parser/lib/types/urlencoded.queryparse@146:10", "qs/lib/parse.exports") {
		t.Errorf("no chain through the urlencoded factory and the extended parser: %+v", v.CallChains)
	}
}

// The same parser called through body-parser itself, as a named export and
// through the deprecated default export (`bodyParser()`), which depd wraps.
func TestNodeTransitiveBodyParserReachesQs(t *testing.T) {
	t.Parallel()
	for name, app := range map[string]string{
		"urlencoded": "const bodyParser = require('body-parser');\nmodule.exports = bodyParser.urlencoded({ extended: true });\n",
		"default":    "const bodyParser = require('body-parser');\nmodule.exports = bodyParser();\n",
	} {
		if v := npmTransitiveVerdict(t, app, "body-parser"); v.Verdict != Reachable {
			t.Errorf("%s: verdict %q (%s), want reachable", name, v.Verdict, v.Reason)
		}
	}
}

// An application that routes with app.get and reads req.query parses no
// body, but express runs its query parser for every request the
// application's router handles: app.get (written by
// `methods.forEach(m => { app[m] = function () {..} })` and copied into the
// application by merge-descriptors) calls lazyrouter, which installs
// `query(this.get('query parser fn'))`, whose middleware calls qs.parse
// (express 4.17.1 lib/application.js:137-147, lib/middleware/query.js:39-46).
// Reach read qs `unreachable`: app.get had no export, and the stitch fell
// back to the functions named get, getters that only throw.
func TestNodeTransitiveExpressRouteReachesQs(t *testing.T) {
	t.Parallel()
	v := npmTransitiveVerdict(t, `const express = require('express');
const app = express();
app.get('/search', (req, res) => res.send(req.query.q));
app.listen(3000);
`)
	if v.Verdict != Reachable {
		t.Fatalf("verdict %q (%s), want reachable", v.Verdict, v.Reason)
	}
	if !chainThrough(v, "app/index.<module>", "express/lib/application.<anonymous>@473:17", "express/lib/application.lazyrouter",
		"express/lib/middleware/query.query", "express/lib/middleware/query.query@39:10", "qs/lib/parse.exports") {
		t.Errorf("no chain through app.get, lazyrouter and the query middleware: %+v", v.CallChains)
	}
}

// app.use installs the router the same way, whatever middleware it mounts:
// an application that only serves static files still parses every query
// string with qs.
func TestNodeTransitiveExpressStaticAppReachesQs(t *testing.T) {
	t.Parallel()
	v := npmTransitiveVerdict(t, `const express = require('express');
const app = express();
app.use(express.static('public'));
app.listen(3000);
`)
	if v.Verdict != Reachable {
		t.Fatalf("verdict %q (%s), want reachable", v.Verdict, v.Reason)
	}
	if !chainThrough(v, "app/index.<module>", "express/lib/application.use", "express/lib/application.lazyrouter",
		"express/lib/middleware/query.query@39:10", "qs/lib/parse.exports") {
		t.Errorf("no chain through app.use and lazyrouter: %+v", v.CallChains)
	}
}

// An application that loads express but builds no app (express.static behind
// a plain http server) never runs qs.parse: no router exists, loading
// body-parser wraps its default export in depd and defines getters, and
// neither calls a parser.
func TestNodeTransitiveExpressStaticStaysUnreachable(t *testing.T) {
	t.Parallel()
	v := npmTransitiveVerdict(t, `const express = require('express');
const files = express.static('public');
require('http').createServer((req, res) => files(req, res, () => { res.statusCode = 404; res.end(); })).listen(3000);
`)
	if v.Verdict != Unreachable {
		t.Fatalf("verdict %q (%s), want unreachable; chains %+v", v.Verdict, v.Reason, v.CallChains)
	}
}
