// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/vulnreach/affected"
)

// body-parser 1.9.0 (testdata/npm-body-parser-1.9, its published index.js and
// lib/, MIT) defines json, raw, text and urlencoded inside a loop over
// lib/types, each with a getter that requires the file. GHSA-27r3-jxmh-p828
// (json's body read inflates without a limit) read unreachable for
// snyk-labs/nodejs-goof, whose app.js:47 mounts `bodyParser.json()`: the
// package exported none of them.
func npmBodyParser19Verdict(t *testing.T, app string) AdvisoryVerdict {
	t.Helper()
	key := ComponentKey{Purl: "pkg:npm/body-parser", Version: "1.9.0"}
	appDir := t.TempDir()
	dir := filepath.Join(appDir, "node_modules", "body-parser")
	copyTree(t, filepath.Join("testdata", "npm-body-parser-1.9", "body-parser"), dir)
	writeGoTree(t, appDir, map[string]string{
		"package.json": `{"name": "app", "version": "1.0.0", "dependencies": {"body-parser": "1.9.0"}}`,
		"index.js":     app,
	})
	export := fragbuild.Build(fragbuild.Input{
		Graph:     buildNodeGraph(t, dir, "body-parser"),
		Ecosystem: fragbuild.EcosystemNode, RootModule: "body-parser", ProjectRoot: dir,
	})
	appExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildNodeGraph(t, appDir, "app"),
		Ecosystem: fragbuild.EcosystemNode, RootModule: "app", ProjectRoot: appDir,
	})
	card := &Card{
		RuleID: RuleIDPrefix + "GHSA-27r3-jxmh-p828", Advisory: "GHSA-27r3-jxmh-p828", PURL: key.Purl,
		Affected: affected.Affected{Ranges: []affected.Range{{Type: affected.TypeSemver, Events: []affected.Event{{Introduced: "0"}, {Fixed: "1.20.3"}}}}},
		Targets: []Target{
			{Function: "body-parser/lib/types/json.json", Role: RoleTrigger},
			{Function: "body-parser/lib/read.read", Role: RoleRootCause},
		},
	}
	return only(t, mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{{Purl: key.Purl, Version: key.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{key: export.ToFragment(key)},
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: []*Card{card}},
	}))
}

func TestNodeBodyParser19JSONReachesRead(t *testing.T) {
	t.Parallel()
	v := npmBodyParser19Verdict(t, `var bodyParser = require('body-parser');
var app = require('express')();
app.use(bodyParser.json());
`)
	if v.Verdict != Reachable {
		t.Fatalf("verdict %q (%s), want reachable", v.Verdict, v.Reason)
	}
	if !chainThrough(v, "app/index.<module>", "body-parser/lib/types/json.json") {
		t.Errorf("no chain through bodyParser.json: %+v", v.CallChains)
	}
}

// The export is the file named after it, not every file of the directory: an
// application that mounts only the text parser does not reach json.
func TestNodeBodyParser19TextOnlyDoesNotReachJSON(t *testing.T) {
	t.Parallel()
	v := npmBodyParser19Verdict(t, `var bodyParser = require('body-parser');
var app = require('express')();
app.use(bodyParser.text());
`)
	for _, target := range v.Targets {
		if target.Function == "body-parser/lib/types/json.json" && target.Reachability == string(Reachable) {
			t.Errorf("json reached from an application that mounts only text: %+v", v.CallChains)
		}
	}
}
