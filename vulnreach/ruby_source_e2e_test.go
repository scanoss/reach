// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/javaruntime"
	"github.com/scanoss/reach/vulnreach/affected"
)

func buildRubyGraph(t *testing.T, dir, module string) *callgraph.CallGraph {
	t.Helper()
	parser := callgraph.NewParserForEcosystem(fragbuild.EcosystemRuby)
	builder := callgraph.NewBuilderForEcosystem(fragbuild.EcosystemRuby, parser)
	if r := callgraph.NewTypeResolverForEcosystem(fragbuild.EcosystemRuby, javaruntime.Config{}); r != nil {
		builder.SetTypeResolver(r)
	}
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

func rubyFixtureFiles() (leaf, mid map[string]string) {
	leaf = map[string]string{
		"lib/codec.rb": `module Codec
  class Parser
    def initialize(raw)
      @raw = unsafe_decode(raw)
    end

    def self.parse_raw(input)
      unsafe_decode(input)
    end

    def self.unsafe_decode(data)
      data.to_s
    end

    def self.format_safe(data)
      data.strip
    end
  end
end
`,
	}
	mid = map[string]string{
		"lib/webframe.rb": `require "codec"

module WebFrame
  class Router
    def handle_body(body)
      Codec::Parser.parse_raw(body)
    end

    def handle_health(msg)
      Codec::Parser.format_safe(msg)
    end
  end
end
`,
	}
	return leaf, mid
}

func runRubySourceFiles(t *testing.T, appFiles map[string]string, leafVersion string, card *Card, directMid bool) *Report {
	t.Helper()
	root := t.TempDir()
	leafDir := filepath.Join(root, "codec")
	midDir := filepath.Join(root, "webframe")
	appDir := filepath.Join(root, "app")
	leafFiles, midFiles := rubyFixtureFiles()
	writeGoTree(t, leafDir, leafFiles)
	writeGoTree(t, midDir, midFiles)
	writeGoTree(t, appDir, appFiles)

	leafKey := ComponentKey{Purl: "pkg:gem/codec", Version: leafVersion}
	midKey := ComponentKey{Purl: "pkg:gem/webframe", Version: "1.0.0"}

	leafExport := fragbuild.Build(fragbuild.Input{
		Graph: buildRubyGraph(t, leafDir, ""), Ecosystem: fragbuild.EcosystemRuby, RootModule: "", ProjectRoot: leafDir,
	})
	midExport := fragbuild.Build(fragbuild.Input{
		Graph: buildRubyGraph(t, midDir, ""), Ecosystem: fragbuild.EcosystemRuby, RootModule: "", ProjectRoot: midDir,
	})
	appExport := fragbuild.Build(fragbuild.Input{
		Graph: buildRubyGraph(t, appDir, ""), Ecosystem: fragbuild.EcosystemRuby, ProjectRoot: appDir,
	})

	var deps []appreach.Dependency
	frags := map[ComponentKey]Fragment{leafKey: leafExport.ToFragment(leafKey)}
	if directMid {
		deps = []appreach.Dependency{
			{Purl: midKey.Purl, Version: midKey.Version, Direct: true, Requires: []string{leafKey.Purl}},
			{Purl: leafKey.Purl, Version: leafKey.Version},
		}
		frags[midKey] = midExport.ToFragment(midKey)
	} else {
		deps = []appreach.Dependency{
			{Purl: leafKey.Purl, Version: leafKey.Version, Direct: true},
		}
	}

	return mustAnalyze(t, Input{
		Dependencies: deps,
		Fragments:    frags,
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: []*Card{card}},
	})
}

func rubyTestCard(target string) *Card {
	return &Card{
		RuleID:   RuleIDPrefix + "RUBY-TEST-1",
		Advisory: "RUBY-TEST-1",
		PURL:     "pkg:gem/codec",
		Affected: affected.Affected{Ranges: []affected.Range{{
			Type:   affected.TypeEcosystem,
			Events: []affected.Event{{Introduced: "0"}, {Fixed: "2.0.0"}},
		}}},
		Targets: []Target{{Function: target, Role: RoleRootCause}},
	}
}

func TestRubySourceDirectReachableAndUnreachable(t *testing.T) {
	t.Parallel()
	card := rubyTestCard("lib.(Codec::Parser).unsafe_decode#1")

	reachApp := map[string]string{
		"app/controllers/home_controller.rb": `require "codec"
class HomeController
  def show(payload)
    Codec::Parser.parse_raw(payload)
  end
end
`,
	}
	v := only(t, runRubySourceFiles(t, reachApp, "1.2.0", card, false))
	if v.Verdict != Reachable {
		t.Fatalf("direct reachable from subdirectory: got %s (%s), want reachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}

	// Constructor .new -> initialize -> unsafe_decode across components.
	ctorApp := map[string]string{
		"app/services/loader.rb": `require "codec"
class Loader
  def load_it(raw)
    Codec::Parser.new(raw)
  end
end
`,
	}
	v = only(t, runRubySourceFiles(t, ctorApp, "1.2.0", card, false))
	if v.Verdict != Reachable {
		t.Fatalf("direct .new -> initialize reachable: got %s (%s), want reachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}

	unreachApp := map[string]string{
		"app/controllers/home_controller.rb": `require "codec"
class HomeController
  def show(payload)
    Codec::Parser.format_safe(payload)
  end
end
`,
	}
	v = only(t, runRubySourceFiles(t, unreachApp, "1.2.0", card, false))
	if v.Verdict != Unreachable {
		t.Fatalf("direct unreachable: got %s (%s), want unreachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}

	// RubyGems version range: fixed version 2.0.0 is not affected, while 2.0.0.pre1 IS affected.
	outFixed := runRubySourceFiles(t, reachApp, "2.0.0", card, false)
	if len(outFixed.Verdicts) != 0 || len(outFixed.NotAffectedVersion) != 1 {
		t.Fatalf("fixed 2.0.0: verdicts=%+v notAffected=%+v", outFixed.Verdicts, outFixed.NotAffectedVersion)
	}
	vPre := only(t, runRubySourceFiles(t, reachApp, "2.0.0.pre1", card, false))
	if vPre.Verdict != Reachable {
		t.Fatalf("prerelease 2.0.0.pre1 (< 2.0.0 in Gem::Version): got %s (%s), want reachable", vPre.Verdict, vPre.Reason)
	}
}

func TestRubySourceTransitiveReachableAndUnreachable(t *testing.T) {
	t.Parallel()
	card := rubyTestCard("lib.(Codec::Parser).unsafe_decode#1")

	reachApp := map[string]string{
		"app/controllers/api_controller.rb": `require "webframe"
class ApiController
  def post(body)
    router = WebFrame::Router.new
    router.handle_body(body)
  end
end
`,
	}
	v := only(t, runRubySourceFiles(t, reachApp, "1.2.0", card, true))
	if v.Verdict != Reachable {
		t.Fatalf("transitive reachable: got %s (%s), want reachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}

	unreachApp := map[string]string{
		"app/controllers/api_controller.rb": `require "webframe"
class ApiController
  def health(msg)
    router = WebFrame::Router.new
    router.handle_health(msg)
  end
end
`,
	}
	v = only(t, runRubySourceFiles(t, unreachApp, "1.2.0", card, true))
	if v.Verdict != Unreachable {
		t.Fatalf("transitive unreachable: got %s (%s), want unreachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}
}
