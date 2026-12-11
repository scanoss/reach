// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// The shapes an HTTP client crate runs a request through (graph-algo-rs-16),
// cut down from reqwest 0.11, hyper 0.14 and h2 0.3: an xh request read
// hyper's chunked decoder (RUSTSEC-2021-0079) and h2's stream reset
// (GHSA-8r5v-vm4m-4g25) unreachable because each link below was lost.

// parseRustCrateFunctions parses a crate laid out on disk and returns, for
// each function key, the keys of its calls and implicit calls.
func parseRustCrateFunctions(t *testing.T, files map[string]string, importPath string) map[string][]string {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		writeRustFile(t, dir, name, content)
	}
	parser := NewRustParser()
	got := map[string][]string{}
	var walk func(string, string)
	walk = func(at, pkg string) {
		parsed, err := parser.ParseDirectory(at, pkg)
		if err != nil {
			t.Fatalf("ParseDirectory(%s): %v", at, err)
		}
		for _, analysis := range parsed {
			for i := range analysis.Functions {
				fn := &analysis.Functions[i]
				key, _ := splitMethodArity(&fn.ID)
				out := got[key]
				for _, call := range append(append([]FunctionCall{}, fn.Calls...), fn.ImplicitCalls...) {
					callee := call.Callee
					fqn, _ := splitMethodArity(&callee)
					out = append(out, fqn)
				}
				sort.Strings(out)
				got[key] = out
			}
		}
		entries, err := os.ReadDir(at)
		if err != nil {
			return
		}
		for _, entry := range entries {
			if entry.IsDir() && !skipCallgraphWalkDir(entry.Name()) {
				walk(filepath.Join(at, entry.Name()), parser.SubPackagePath(pkg, entry.Name()))
			}
		}
	}
	walk(filepath.Join(dir, "src"), importPath)
	return got
}

func assertRustCalls(t *testing.T, got map[string][]string, caller string, callees ...string) {
	t.Helper()
	calls, ok := got[caller]
	if !ok {
		keys := make([]string, 0, len(got))
		for k := range got {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		t.Fatalf("no function %s; functions %v", caller, keys)
	}
	for _, want := range callees {
		found := false
		for _, c := range calls {
			found = found || c == want
		}
		if !found {
			t.Errorf("%s does not call %s; calls %v", caller, want, calls)
		}
	}
}

func assertRustNoCall(t *testing.T, got map[string][]string, caller, callee string) {
	t.Helper()
	for _, c := range got[caller] {
		if c == callee {
			t.Errorf("%s calls %s; want no such call", caller, callee)
		}
	}
}

// reqwest's blocking client runs every request on the async client it
// builds in a background thread: `let client = match builder.build() {
// Err(e) => { ..; return; } Ok(v) => v };` then `client.execute(req)`. Both
// client modules declare a Client and a ClientBuilder; build's `->
// crate::Result<Client>` names the async one, and the async builder is
// written through `async_impl::ClientBuilder`, which async_impl/mod.rs only
// re-exports. The async client then reaches hyper through a field of a
// type alias behind an Arc: `self.inner.hyper.request(req)`.
func TestRustAsyncClientReachesItsEngine(t *testing.T) {
	got := parseRustCrateFunctions(t, map[string]string{
		"Cargo.toml": "[package]\nname = \"rq\"\nversion = \"0.1.0\"\nedition = \"2018\"\n",
		"src/lib.rs": `pub mod async_impl;
pub mod blocking;
pub mod engine;
pub struct Error;
pub type Result<T> = std::result::Result<T, Error>;
`,
		"src/engine.rs": `pub struct Engine;
impl Engine {
    pub fn request(&self) {}
}
`,
		"src/async_impl/mod.rs": `pub use self::client::{Client, ClientBuilder};
mod client;
`,
		"src/async_impl/client.rs": `use std::sync::Arc;
type HyperClient = crate::engine::Engine;
pub struct Client {
    inner: Arc<ClientRef>,
}
struct ClientRef {
    hyper: HyperClient,
}
pub struct ClientBuilder;
impl ClientBuilder {
    pub fn build(self) -> crate::Result<Client> {
        unimplemented!()
    }
}
impl Client {
    pub fn execute(&self) {
        self.inner.hyper.request();
    }
}
`,
		"src/blocking/mod.rs": `pub mod client;
`,
		"src/blocking/client.rs": `use crate::async_impl;
pub struct Client;
pub struct ClientBuilder {
    inner: async_impl::ClientBuilder,
}
impl ClientBuilder {
    pub fn build(self) -> crate::Result<Client> {
        unimplemented!()
    }
    pub fn spawn(self) {
        let builder = self.inner;
        let client = match builder.build() {
            Err(_) => {
                return;
            }
            Ok(v) => v,
        };
        client.execute();
    }
}
`,
	}, "rq")
	assertRustCalls(t, got, "rq::blocking::client.ClientBuilder.spawn", "rq::async_impl::client.Client.execute")
	assertRustNoCall(t, got, "rq::blocking::client.ClientBuilder.spawn", "rq::blocking::client.Client.execute")
	assertRustCalls(t, got, "rq::async_impl::client.Client.execute", "rq::engine.Engine.request")
}

// hyper 0.14 declares its client inside its own `cfg_feature!` macro, whose
// body tree-sitter reads as a token tree: none of its items, functions or
// re-exports existed. A body that parses as items is read as items; one that
// does not (`lazy_static!`) stays a token tree.
func TestRustItemMacroBodiesAreItems(t *testing.T) {
	got := parseRustCrateFunctions(t, map[string]string{
		"Cargo.toml": "[package]\nname = \"hy\"\nversion = \"0.1.0\"\nedition = \"2018\"\n",
		"src/lib.rs": `macro_rules! cfg_feature {
    ($($item:item)*) => { $($item)* };
}
cfg_feature! {
    #![feature = "client"]
    pub mod client;
    pub use crate::client::Client;
}
pub fn entry() {
    client::Client::new().request();
}
`,
		"src/client.rs": `pub struct Client;
cfg_feature! {
    impl Client {
        pub fn new() -> Client {
            Client
        }
        pub fn request(&self) {
            dispatch();
        }
    }
    cfg_feature! {
        fn dispatch() {
            decode();
        }
    }
}
fn decode() {}
lazy_static! {
    static ref LIMIT: usize = compute();
}
fn compute() -> usize { 1 }
`,
	}, "hy")
	assertRustCalls(t, got, "hy.entry", "hy::client.Client.new", "hy::client.Client.request")
	assertRustCalls(t, got, "hy::client.Client.request", "hy::client.dispatch")
	assertRustCalls(t, got, "hy::client.dispatch", "hy::client.decode")
}

// No code of hyper or reqwest calls the poll of the futures they build:
// tokio or `.await` does. Building a value of a type the crate implements
// Future (or Stream) for references its poll (poll_next), an enum's variant
// included; building any other value references nothing.
func TestRustBuildingAFutureReferencesItsPoll(t *testing.T) {
	got := parseRustCrateFunctions(t, map[string]string{
		"Cargo.toml": "[package]\nname = \"fu\"\nversion = \"0.1.0\"\nedition = \"2018\"\n",
		"src/lib.rs": `use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

pub struct Pending {
    n: u8,
}
impl Future for Pending {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        decode();
        Poll::Ready(())
    }
}

pub enum ProtoClient {
    H1 { n: u8 },
}
impl Future for ProtoClient {
    type Output = ();
    fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        Poll::Ready(())
    }
}

pub struct Frames;
impl futures_core::Stream for Frames {
    type Item = u8;
    fn poll_next(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Option<u8>> {
        Poll::Ready(None)
    }
}

pub struct Config {
    n: u8,
}

fn decode() {}

pub fn execute() -> Pending {
    Pending { n: 0 }
}

pub fn handshake() -> ProtoClient {
    ProtoClient::H1 { n: 1 }
}

pub fn frames() -> Frames {
    Frames {}
}

pub fn config() -> Config {
    Config { n: 2 }
}
`,
	}, "fu")
	assertRustCalls(t, got, "fu.execute", "fu.Pending.poll")
	assertRustCalls(t, got, "fu.handshake", "fu.ProtoClient.poll")
	assertRustCalls(t, got, "fu.frames", "fu.Frames.poll_next")
	if calls := got["fu.config"]; len(calls) != 0 {
		t.Errorf("fu.config calls %v, want nothing", calls)
	}
}

// h2's client connection holds `inner: proto::Connection<..>`, a type
// proto/mod.rs re-exports only inside the crate (`pub(crate) use
// self::connection::{Config, Connection};`). No consumer can name that path, so the
// stitch's exports never joined `h2::proto.(Connection).poll`; the receiver
// is keyed in the module that declares the type. The client's own type is a
// Connection too, so the bare name has no single declaring module.
func TestRustCrateVisibleReExportKeysTheDeclaringModule(t *testing.T) {
	got := parseRustCrateFunctions(t, map[string]string{
		"Cargo.toml": "[package]\nname = \"htwo\"\nversion = \"0.1.0\"\nedition = \"2018\"\n",
		"src/lib.rs": `mod proto;
pub mod client;
pub mod server;
`,
		"src/server.rs": `pub struct Connection<T> {
    io: T,
}
`,
		"src/proto/mod.rs": `mod connection;
pub(crate) use self::connection::{Config, Connection};
`,
		"src/proto/connection.rs": `pub struct Config;
pub struct Connection<T, P, B> {
    io: T,
    peer: P,
    buf: B,
}
impl<T, P, B> Connection<T, P, B> {
    pub fn poll(&mut self) {}
}
`,
		"src/client.rs": `use crate::proto;
pub struct Peer;
pub struct Connection<T, B> {
    inner: proto::Connection<T, Peer, B>,
}
impl<T, B> Connection<T, B> {
    pub fn run(&mut self) {
        self.inner.poll();
    }
}
`,
	}, "htwo")
	assertRustCalls(t, got, "htwo::client.Connection.run", "htwo::proto::connection.Connection.poll")
}
