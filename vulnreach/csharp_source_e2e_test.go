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

func buildCSharpGraph(t *testing.T, dir, module string) *callgraph.CallGraph {
	t.Helper()
	parser := callgraph.NewParserForEcosystem(fragbuild.EcosystemCSharp)
	builder := callgraph.NewBuilderForEcosystem(fragbuild.EcosystemCSharp, parser)
	if r := callgraph.NewTypeResolverForEcosystem(fragbuild.EcosystemCSharp, javaruntime.Config{}); r != nil {
		builder.SetTypeResolver(r)
	}
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: module}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

func csharpFixtureFiles() (leaf, mid map[string]string) {
	leaf = map[string]string{
		"Parser.cs": `namespace Acme.Codec
{
    public class JsonReader
    {
        public static string ParseRaw(string input)
        {
            return UnsafeDecode(input);
        }

        public static string UnsafeDecode(string data)
        {
            return data;
        }

        public static string FormatSafe(string data)
        {
            return data.Trim();
        }
    }
}
`,
	}
	mid = map[string]string{
		"Router.cs": `using Acme.Codec;

namespace Acme.Web
{
    public class RequestRouter
    {
        public string HandleBody(string body)
        {
            return JsonReader.ParseRaw(body);
        }

        public string HandleHealth(string msg)
        {
            return JsonReader.FormatSafe(msg);
        }
    }
}
`,
	}
	return leaf, mid
}

func runCSharpSource(t *testing.T, appSource, leafVersion string, card *Card, directMid bool) *Report {
	t.Helper()
	root := t.TempDir()
	leafDir := filepath.Join(root, "Acme.Codec")
	midDir := filepath.Join(root, "Acme.Web")
	appDir := filepath.Join(root, "App")
	leafFiles, midFiles := csharpFixtureFiles()
	writeGoTree(t, leafDir, leafFiles)
	writeGoTree(t, midDir, midFiles)
	writeGoTree(t, appDir, map[string]string{"Program.cs": appSource})

	leafKey := ComponentKey{Purl: "pkg:nuget/Acme.Codec", Version: leafVersion}
	midKey := ComponentKey{Purl: "pkg:nuget/Acme.Web", Version: "1.0.0"}

	leafExport := fragbuild.Build(fragbuild.Input{
		Graph: buildCSharpGraph(t, leafDir, "Acme.Codec"), Ecosystem: fragbuild.EcosystemCSharp, RootModule: "Acme.Codec", ProjectRoot: leafDir,
	})
	midExport := fragbuild.Build(fragbuild.Input{
		Graph: buildCSharpGraph(t, midDir, "Acme.Web"), Ecosystem: fragbuild.EcosystemCSharp, RootModule: "Acme.Web", ProjectRoot: midDir,
	})
	appExport := fragbuild.Build(fragbuild.Input{
		Graph: buildCSharpGraph(t, appDir, ""), Ecosystem: fragbuild.EcosystemCSharp, ProjectRoot: appDir,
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

func csharpTestCard(target string) *Card {
	return &Card{
		RuleID:   RuleIDPrefix + "CSHARP-TEST-1",
		Advisory: "CSHARP-TEST-1",
		PURL:     "pkg:nuget/Acme.Codec",
		Affected: affected.Affected{Ranges: []affected.Range{{
			Type:   affected.TypeEcosystem,
			Events: []affected.Event{{Introduced: "0"}, {Fixed: "2.0.0"}},
		}}},
		Targets: []Target{{Function: target, Role: RoleRootCause}},
	}
}

func TestCSharpSourceDirectReachableAndUnreachable(t *testing.T) {
	t.Parallel()
	card := csharpTestCard("Acme.Codec.(JsonReader).UnsafeDecode#1")

	reachApp := `using Acme.Codec;

namespace MyApp
{
    public class Program
    {
        public static void Main(string[] args)
        {
            JsonReader.ParseRaw(args[0]);
        }
    }
}
`
	v := only(t, runCSharpSource(t, reachApp, "1.2.0", card, false))
	if v.Verdict != Reachable {
		t.Fatalf("direct reachable: got %s (%s), want reachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}

	unreachApp := `using Acme.Codec;

namespace MyApp
{
    public class Program
    {
        public static void Main(string[] args)
        {
            JsonReader.FormatSafe(args[0]);
        }
    }
}
`
	v = only(t, runCSharpSource(t, unreachApp, "1.2.0", card, false))
	if v.Verdict != Unreachable {
		t.Fatalf("direct unreachable: got %s (%s), want unreachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}

	// NuGetVersion range: 2.0.0.0 == 2.0.0 (not affected), while 2.0.0-rc.1 < 2.0.0 (affected).
	outFixed := runCSharpSource(t, reachApp, "2.0.0.0", card, false)
	if len(outFixed.Verdicts) != 0 || len(outFixed.NotAffectedVersion) != 1 {
		t.Fatalf("fixed 2.0.0.0: verdicts=%+v notAffected=%+v", outFixed.Verdicts, outFixed.NotAffectedVersion)
	}
	vPre := only(t, runCSharpSource(t, reachApp, "2.0.0-rc.1", card, false))
	if vPre.Verdict != Reachable {
		t.Fatalf("prerelease 2.0.0-rc.1 (< 2.0.0 in NuGetVersion): got %s (%s), want reachable", vPre.Verdict, vPre.Reason)
	}
}

func TestCSharpSourceTransitiveReachableAndUnreachable(t *testing.T) {
	t.Parallel()
	card := csharpTestCard("Acme.Codec.(JsonReader).UnsafeDecode#1")

	reachApp := `using Acme.Web;

namespace MyApp
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var router = new RequestRouter();
            router.HandleBody(args[0]);
        }
    }
}
`
	v := only(t, runCSharpSource(t, reachApp, "1.2.0", card, true))
	if v.Verdict != Reachable {
		t.Fatalf("transitive reachable: got %s (%s), want reachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}

	unreachApp := `using Acme.Web;

namespace MyApp
{
    public class Program
    {
        public static void Main(string[] args)
        {
            var router = new RequestRouter();
            router.HandleHealth("ok");
        }
    }
}
`
	v = only(t, runCSharpSource(t, unreachApp, "1.2.0", card, true))
	if v.Verdict != Unreachable {
		t.Fatalf("transitive unreachable: got %s (%s), want unreachable; chains=%+v", v.Verdict, v.Reason, v.CallChains)
	}
}
