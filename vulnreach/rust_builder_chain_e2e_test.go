// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"testing"

	"github.com/scanoss/reach/appreach"
	"github.com/scanoss/reach/callgraph"
	"github.com/scanoss/reach/fragbuild"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The Rust builder-chain end-to-end test builds a library crate and an
// application from real Rust source the way the client's reach command does
// (each crate on its own, the application without the library's source),
// stitches them and reads the verdict of one card on one library function.
// It pins xh 0.9 against reqwest 0.11 (D6 hyper RUSTSEC-2021-0079, D7 h2
// GHSA-8r5v-vm4m-4g25): the client is built with
// `Client::builder().redirect(..)`, reassigned through the builder's
// methods and finished with `.build()?`, and every call after the first
// link was untyped in the application's graph, so the request it executes
// read unreachable.

var rustNetlibKey = ComponentKey{Purl: "pkg:cargo/netlib", Version: "1.0.0"}

// rustNetlib has two clients of the same names in two modules, as reqwest's
// blocking and async ones: the blocking builder's build returns the blocking
// Client, whose execute reads a chunk size.
var rustNetlib = map[string]string{
	"Cargo.toml": "[package]\nname = \"netlib\"\nversion = \"1.0.0\"\nedition = \"2018\"\n",
	"src/lib.rs": `pub mod blocking;
pub mod nonblocking;

pub struct Error;

pub type Result<T> = std::result::Result<T, Error>;
`,
	"src/blocking.rs": `pub struct Client {
    gzip: bool,
}

pub struct ClientBuilder {
    gzip: bool,
}

impl Client {
    pub fn builder() -> ClientBuilder {
        ClientBuilder { gzip: false }
    }

    pub fn execute(&self, request: u32) -> crate::Result<u32> {
        read_size(request)
    }
}

impl ClientBuilder {
    pub fn gzip(self, enable: bool) -> ClientBuilder {
        ClientBuilder { gzip: enable }
    }

    pub fn timeout(self, seconds: u64) -> ClientBuilder {
        audit_timeout(seconds);
        self
    }

    pub fn build(self) -> crate::Result<Client> {
        Ok(Client { gzip: self.gzip })
    }
}

pub fn read_size(chunk: u32) -> crate::Result<u32> {
    Ok(chunk)
}

pub fn audit_timeout(seconds: u64) -> u64 {
    seconds
}
`,
	"src/nonblocking.rs": `pub struct Client;

pub struct ClientBuilder;

impl Client {
    pub fn builder() -> ClientBuilder {
        ClientBuilder
    }

    pub fn execute(&self, request: u32) -> crate::Result<u32> {
        decode_frame(request)
    }
}

impl ClientBuilder {
    pub fn build(self) -> crate::Result<Client> {
        Ok(Client)
    }
}

pub fn decode_frame(frame: u32) -> crate::Result<u32> {
    Ok(frame)
}
`,
}

// rustXhMain builds its client as xh's main does.
const rustXhMain = `use netlib::blocking::Client;

fn main() -> netlib::Result<()> {
    let mut client = Client::builder().gzip(true);
    if std::env::args().count() > 2 {
        client = client.gzip(false);
    }
    let client = client.build()?;
    client.execute(7)?;
    Ok(())
}
`

func buildRustGraph(t *testing.T, dir, crate string) *callgraph.CallGraph {
	t.Helper()
	parser := callgraph.NewParserForEcosystem(fragbuild.EcosystemRust)
	builder := callgraph.NewBuilderForEcosystem(fragbuild.EcosystemRust, parser)
	graph, err := builder.BuildFromDirectories([]callgraph.PackageDir{{Dir: dir, ImportPath: crate}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	return graph
}

// rustSourceVerdict builds netlib and an application whose main.rs is main,
// and returns the verdict of a card whose only target is target.
func rustSourceVerdict(t *testing.T, main, target string) AdvisoryVerdict {
	t.Helper()
	root := t.TempDir()
	libDir := filepath.Join(root, "netlib")
	appDir := filepath.Join(root, "app")
	writeGoTree(t, libDir, rustNetlib)
	writeGoTree(t, appDir, map[string]string{
		"Cargo.toml":  "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2018\"\n\n[dependencies]\nnetlib = \"1.0.0\"\n",
		"src/main.rs": main,
	})
	libExport := fragbuild.Build(fragbuild.Input{
		Graph: buildRustGraph(t, libDir, "netlib"), Ecosystem: fragbuild.EcosystemRust, RootModule: "netlib", ProjectRoot: libDir,
	})
	appExport := fragbuild.Build(fragbuild.Input{
		Graph: buildRustGraph(t, appDir, ""), Ecosystem: fragbuild.EcosystemRust, ProjectRoot: appDir,
	})
	card := &Card{
		RuleID: RuleIDPrefix + "RUST-TEST-1", Advisory: "RUST-TEST-1", PURL: rustNetlibKey.Purl,
		Affected: affected.Affected{Ranges: []affected.Range{{Type: affected.TypeSemver, Events: []affected.Event{{Introduced: "0"}, {Fixed: "1.1.0"}}}}},
		Targets:  []Target{{Function: target, Role: RoleRootCause}},
	}
	return only(t, mustAnalyze(t, Input{
		Dependencies: []appreach.Dependency{{Purl: rustNetlibKey.Purl, Version: rustNetlibKey.Version, Direct: true}},
		Fragments:    map[ComponentKey]Fragment{rustNetlibKey: libExport.ToFragment(rustNetlibKey)},
		CallSites:    &appExport,
		Cards:        &CardSet{Cards: []*Card{card}},
	}))
}

// The client a builder chain returns runs its own execute: the chunk read is
// reachable. A builder method the application never calls, and the execute
// of the other module's client of the same name, are not.
func TestRustSourceBuilderChainReachesTheBuiltClient(t *testing.T) {
	t.Parallel()
	for target, want := range map[string]Verdict{
		"netlib::blocking.read_size":       Reachable,
		"netlib::blocking.audit_timeout":   Unreachable,
		"netlib::nonblocking.decode_frame": Unreachable,
	} {
		if got := rustSourceVerdict(t, rustXhMain, target); got.Verdict != want {
			t.Errorf("%s: verdict %s (%s), want %s; %+v", target, got.Verdict, got.Reason, want, got)
		}
	}
}
