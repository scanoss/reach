// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/skip"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The Node source end-to-end tests build an npm library and an application
// from real JavaScript the way the client's reach command does (the library
// as its own project), stitch them and read the verdict of one card on one
// library function.

const (
	nodeLibName    = "httplib"
	nodeLibVersion = "1.0.0"
)

var nodeLibKey = ComponentKey{Purl: "pkg:npm/" + nodeLibName, Version: nodeLibVersion}

func buildNodeGraph(t *testing.T, dir, module string) *callgraph.CallGraph {
	t.Helper()
	parser := callgraph.NewParserForEcosystem(fragbuild.EcosystemNode)
	builder := callgraph.NewBuilderForEcosystem(fragbuild.EcosystemNode, parser)
	// The skip patterns of the client's build and of the mining service: a
	// package's dist/ that its manifest loads from is read, not skipped.
	builder.SetSkipMatcher(skip.NewMatcher(skip.WithDefaultTestPatterns(skip.DefaultPatternsForTarget(dir)), true))
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

// nodeSourceVerdict builds lib (the npm package httplib, installed under the
// application's node_modules) and app, and returns the verdict of a card
// whose only target is target.
func nodeSourceVerdict(t *testing.T, lib, app map[string]string, target string) AdvisoryVerdict {
	t.Helper()
	appDir := t.TempDir()
	libDir := filepath.Join(appDir, "node_modules", nodeLibName)
	if _, ok := lib["package.json"]; !ok {
		lib["package.json"] = `{"name": "` + nodeLibName + `", "version": "` + nodeLibVersion + `", "main": "index.js"}`
	}
	app["package.json"] = `{"name": "app", "version": "1.0.0", "dependencies": {"` + nodeLibName + `": "` + nodeLibVersion + `"}}`
	writeGoTree(t, libDir, lib)
	writeGoTree(t, appDir, app)

	libExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildNodeGraph(t, libDir, nodeLibName),
		Ecosystem: fragbuild.EcosystemNode, RootModule: nodeLibName, ProjectRoot: libDir,
	})
	appExport := fragbuild.Build(fragbuild.Input{
		Graph:     buildNodeGraph(t, appDir, "app"),
		Ecosystem: fragbuild.EcosystemNode, RootModule: "app", ProjectRoot: appDir,
	})
	card := &Card{
		RuleID: RuleIDPrefix + "NODE-TEST-1", Advisory: "NODE-TEST-1", PURL: nodeLibKey.Purl,
		Affected: affected.Affected{Ranges: []affected.Range{{Type: affected.TypeSemver, Events: []affected.Event{{Introduced: "0"}, {Fixed: "1.1.0"}}}}},
		Targets:  []Target{{Function: target, Role: RoleRootCause}},
	}
	return only(t, mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{{Purl: nodeLibKey.Purl, Version: nodeLibKey.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{nodeLibKey: libExport.ToFragment(nodeLibKey)},
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: []*Card{card}},
	}))
}

// An HTTP client in the shape of axios 0.21: the request method queues the
// dispatcher in an array and hands it to a promise (`promise.then(
// chain.shift(), ..)`), the dispatcher calls the adapter the defaults hold,
// and the browser adapter registers its response handler on the request
// object (`req.onreadystatechange = function handleLoad`) before
// `req.send()`. The handler parses the headers with a trim helper. Reach read
// the helper `unreachable` (axios 0.21's utils.trim, called on every browser
// response) because neither hand-over had an edge.
var nodeHTTPClientLib = map[string]string{
	"index.js": `var utils = require('./utils');
var dispatchRequest = require('./dispatchRequest');
function Client(config) { this.defaults = config; }
Client.prototype.request = function request(config) {
  var chain = [dispatchRequest, undefined];
  var promise = Promise.resolve(config);
  while (chain.length) {
    promise = promise.then(chain.shift(), chain.shift());
  }
  return promise;
};
function create(config) { return new Client(config || {}); }
module.exports = { create: create, Client: Client, utils: utils };
`,
	"defaults.js": `function getDefaultAdapter() {
  var adapter;
  if (typeof XMLHttpRequest !== 'undefined') {
    adapter = require('./xhr');
  }
  return adapter;
}
module.exports = { adapter: getDefaultAdapter() };
`,
	"dispatchRequest.js": `var defaults = require('./defaults');
module.exports = function dispatchRequest(config) {
  var adapter = config.adapter || defaults.adapter;
  return adapter(config);
};
`,
	"xhr.js": `var parseHeaders = require('./parseHeaders');
module.exports = function xhrAdapter(config) {
  return new Promise(function dispatchXhrRequest(resolve) {
    var req = new XMLHttpRequest();
    req.open('GET', config.url, true);
    req.onreadystatechange = function handleLoad() {
      resolve(parseHeaders(req.getAllResponseHeaders()));
    };
    req.send(null);
  });
};
`,
	"parseHeaders.js": `var utils = require('./utils');
module.exports = function parseHeaders(headers) {
  var parsed = {};
  utils.forEach(headers.split('\n'), function parser(line) {
    parsed[utils.trim(line)] = true;
  });
  return parsed;
};
`,
	"utils.js": `function trim(str) { return str.replace(/^\s*/, '').replace(/\s*$/, ''); }
function forEach(xs, fn) { for (var i = 0; i < xs.length; i++) { fn.call(null, xs[i], i); } }
module.exports = { trim: trim, forEach: forEach };
`,
}

func TestNodeSourceHandedOverDispatchAndHandler(t *testing.T) {
	app := map[string]string{"client.js": `const httplib = require('httplib');
const api = httplib.create({ baseURL: 'https://example.test' });
async function load(id) { return api.request({ url: '/items/' + id }); }
module.exports = { load };
`}
	reachedOrUndecided(t, nodeSourceVerdict(t, cloneFiles(nodeHTTPClientLib), app, nodeLibName+"/utils.trim"))
}

func cloneFiles(files map[string]string) map[string]string {
	out := make(map[string]string, len(files))
	for k, v := range files {
		out[k] = v
	}
	return out
}
