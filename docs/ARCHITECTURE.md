# reach architecture

reach turns source code into a typed call graph and answers "which code
reaches this function?". It does that in two settings: on one live graph
built from source, and across a dependency closure stitched from stored
per-component graphs (fragments). A domain supplies the knowledge and the
targets; reach supplies everything between.

## Data flow

```
source tree (+ dependency JARs / installed packages, type-only)
   │
   ▼
1. Parse              callgraph parsers (tree-sitter, one per ecosystem)
   │                  → FileAnalysis: declarations, call sites, imports, type facts
   ▼
2. Build graph        callgraph.Builder.BuildFromDirectories
   │                  → CallGraph: Functions, Callers (reverse index), supertypes
   ▼
3. Resolve types      TypeResolver (bytecode, JDK platform signatures, Python
   │                  dependency signatures, manifests) + contracts from the
   │                  domain's KB → call targets corrected, return types inferred
   ▼
4a. Live reachability graphwalk over CallGraph.Callers, from a target back to
   │                  roots or entry points (callgraph/entrypoints)
   ▼
4b. Fragment          fragbuild.Build → GraphFragmentExport: one component's
   │                  structural graph; the domain adds its target annotations,
   │                  ToFragment → graphfrag.Fragment, stored as graph-fragment JSON
   ▼
5. Stitch             graphfrag.Stitch over the dependency closure's fragments
                      → Result.Chains; Result.ToCallgraphExport renders JSON
```

| Step | Entry point | Input | Output |
|---|---|---|---|
| 1 Parse | `callgraph.NewParserForEcosystem` | Source files | Per-file analyses |
| 2 Build | `Builder.BuildFromDirectories(packages, typeOnlyPackages)` | Package directories; type-only ones are indexed, not parsed | `*CallGraph` |
| 3 Resolve | `Builder.SetTypeResolver`, `callgraph.NewTypeResolverForEcosystem` | JARs, JDK, installed packages, contracts | Typed edges in the same `CallGraph` |
| 4a Walk | `graphwalk.Reach`, `Routes`, `Count` | Adjacency function + target | Reachable set, routes |
| 4b Store | `fragbuild.Build`; `graphfrag.EncodeFragment`, `DecodeFragment`, `GraphFragmentExport.ToFragment` | `CallGraph`; `Fragment` / JSON | `GraphFragmentExport`; JSON / `Fragment` |
| 5 Stitch | `graphfrag.Stitch`, `StitchWithOptions` | Root, `DependencyGraph`, fragments | `*Result` |

Steps 2 and 3 run inside one `BuildFromDirectories` call: the builder parses,
indexes callers, then runs type resolution and the contract passes that
correct call targets.

`fragbuild.Build` turns a `CallGraph` into its graph fragment
(`GraphFragmentExport`), the input `cardmatch` reads. After the domain
annotates its targets, `ToFragment` turns it into the `Fragment` the stitch
composes.

## Packages

| Package | Role | Imports |
|---|---|---|
| `callgraph` | Parsers, builder, type resolvers, tracing | `callgraph/contracts`, `callgraph/entrypoints`, `graphwalk`, `skip`, `javaruntime`, `perf` |
| `callgraph/contracts` | KB loader and validation; `SetSource`, `SetHints` | standard library, YAML |
| `callgraph/entrypoints` | Framework entry-point catalog (embedded YAML per framework) | YAML |
| `graphfrag` | Fragment model and wire schema, stitcher, callgraph renderer | `graphwalk`, `purl` |
| `graphfrag/equiv` | Semantic diff of two callgraph exports | `graphfrag` |
| `graphwalk` | Generic backward traversal (`Reach`, `Condense`, `Count`, `Routes`, `Select`) | standard library |
| `skip`, `javaruntime`, `perf`, `purl` | Support packages the builder and stitcher use | — |
| `language`, `paramcondition` | For domains: language detection of a directory; the `param[<selector>]<op><value>` condition parser. Of reach's packages only `cryptoreach` imports them | — |
| `cardmatch` | Cards matcher: a ruleset (card files, rule YAML) against a fragment's call sites ([CARDMATCH.md](CARDMATCH.md)) | `graphfrag`, `parsememo`, YAML, regexp2 |
| `parsememo` | Cross-process parse memo, bound to the binary | standard library |
| `fragbuild` | Builds the graph fragment of a call graph | `callgraph`, `callgraph/contracts`, `cpreproc`, `graphfrag`, `purl` |
| `cpreproc` | Statically false C preprocessor regions of a C or C++ file | standard library, zerolog |
| `configfile` | Configuration files read into generic entries (file, position, path, raw value); knows formats, not domains | `skip` |
| `appreach` | Application reachability over a pinned closure: closure parsing, dependency-graph splice, fixed stitch policy, verdicts | `graphfrag`, `purl`, packageurl-go |
| `cryptoreach` | Crypto caller of `appreach`: the SCANOSS API's reachability request and response, findings, info codes, PQC migration annotation | `appreach`, `graphfrag`, `paramcondition`, `cryptoreach/*`, packageurl-go, semver, go-enry |
| `cryptoreach/conditioned`, `cryptoreach/pqc`, `cryptoreach/schema` | Conditioned crypto rules and their expansion over a closure; PQC classification and classical security assessment from crypto-pqc-dataset; the findings report schema | `graphfrag`, `paramcondition`, crypto-pqc-dataset |
| `vulnreach` | Vulnerability caller of `appreach`: cards, target annotation, three-valued conditions, fail-closed verdicts ([VULNREACH.md](VULNREACH.md)) | `appreach`, `cardmatch`, `graphfrag`, `vulnreach/affected` |
| `vulnreach/affected` | OSV affected-range evaluator: semver, PEP 440 and Maven orderings | semver |
| `internal/importguard` | Test-only: keeps reach's imports to the standard library, reach and an allowed module list | — |
| `internal/rulesetguard` | Test-only: fails on ruleset-shaped content anywhere in the repository (rule-id-shaped tokens, crypto rule files outside testdata, unmarked rule fixtures) | — |

The layout is flat on purpose: every package is importable by applications,
so none is under `internal/` except the test-only guards and cardmatch's
JavaScript pattern parser (`cardmatch/internal/jspat`). `graphfrag` does not
import `callgraph`: a service that only stitches stored fragments does not
pull in the parsers.

## What a domain injects

| Injection | API | Effect | Default |
|---|---|---|---|
| Contracts KB | `contracts.SetSource(fsys fs.FS)` | One directory per ecosystem (`java`, `python`, `go`, `node`, `c`, `cpp`, `rust`) of `*.yaml` contracts: return types, parameter roles, type hierarchy | None: every ecosystem loads an empty KB |
| Hints | `contracts.SetHints(contracts.Hints{...})` | `JavaWildcardTypePackages` (which package a wildcard import resolves a simple class name to), `InferenceTriggerTypes` (declared return types vague enough to refine) | Zero hints |
| Cache root | `callgraph.NewDiskBytecodeIndexCache(root)` → `JavaBytecodeTypeResolver.SetBytecodeIndexCache`; `callgraph.NewDiskPythonSignatureIndexCache(root)` → `PythonTypeResolverChain.SetSignatureIndexCache` | Reuses JAR and Python package indexes across runs, in `root/bytecode/` and `root/python-signatures/` | No disk cache |
| Targets | The functions the domain asks about | Live: start a walk at them. Stitch: annotate them on the fragment that declares them | — |

Install the KB and hints once, before the first build. A common pattern is an
`init` in the domain's KB package that embeds the YAML (`go:embed`) and calls
both setters, so importing that package installs it. `SetSource` drops the
KBs parsed from the previous source.

Rule for engine code: no domain knowledge. A parser or resolver never
hard-codes a particular library; that knowledge arrives through the KB.

## Schema versioning

Five identifiers ship in stored and served JSON. They are independent.

| Identifier | Constant | Bumps when | Who reads it |
|---|---|---|---|
| Graph-fragment schema | `graphfrag.SchemaVersion` (`graph-fragment-1.x`) | The fragment wire format changes | `DecodeFragment`; decodes older versions |
| Callgraph schema | `graphfrag.CallgraphSchemaVersion` (inlined frames), `CallgraphInternedSchemaVersion` (interned frames) | The rendered callgraph contract changes | Consumers of `ToCallgraphExport` |
| Graph algorithm, Java and default | `graphfrag.GraphAlgoVersion` (`graph-algo-N`) | Graph construction changes the structural graph of Java (or of an ecosystem without its own id) | Fragment caches |
| Graph algorithm, Python | `graphfrag.GraphAlgoVersionPython` (`graph-algo-py-N`) | Graph construction changes the structural graph of Python | Fragment caches |
| Graph algorithm, Rust | `graphfrag.GraphAlgoVersionRust` (`graph-algo-rs-N`) | Graph construction changes the structural graph of Rust | Fragment caches |
| Graph algorithm, Node | `graphfrag.GraphAlgoVersionNode` (`graph-algo-node-N`) | Graph construction changes the structural graph of JavaScript or TypeScript | Fragment caches |
| Graph algorithm, Go | `graphfrag.GraphAlgoVersionGo` (`graph-algo-go-N`) | Graph construction changes the structural graph of Go | Fragment caches |
| Graph algorithm, C | `graphfrag.GraphAlgoVersionC` (`graph-algo-c-N`) | Graph construction changes the structural graph of C | Fragment caches |
| Graph algorithm, C++ | `graphfrag.GraphAlgoVersionCPP` (`graph-algo-cpp-N`) | Graph construction changes the structural graph of C++ | Fragment caches |

`graphfrag.GraphAlgoVersionFor(ecosystem)` returns the id for an ecosystem.
A fragment carries its id in `scan_metadata.graph_algo_version`.

### Why outputs must stay stable

| Consumer | What breaks if a graph changes without a bump |
|---|---|
| Stored fragments (a mining service keys cached structural graphs on the graph algorithm id) | Old graphs are served as if current; stitched answers mix construction versions |
| Re-detection on a stored graph (crypto-finder `annotate`) | Detection runs on a graph that no longer matches what a fresh build produces |
| Callgraph JSON consumers | Keys or meaning change under an unchanged schema version |

The converse also costs: bumping an id re-mines every stored graph of that
ecosystem. Bump only the ecosystem whose graphs changed.

### The guard

reach defines the ids; the test that enforces them lives in crypto-finder
(`internal/graphalgoguard`, `TestGraphAlgoVersionGuard`), because it drives
crypto-finder's scan over a fixed corpus per ecosystem. It hashes the
structural part of each fragment and fails when a hash changes while the
ecosystem's id stays the same. An engine change that alters graphs therefore
lands as: bump the id here, tag reach, bump reach in crypto-finder, refresh
the guard's golden there.

Each bump is documented in the comment above its constant
(`graphfrag/graph_algo.go`, `graphfrag/export.go`).

## Post-quantum dates of a finding

`cryptoreach/pqc` dates each finding by its own curve or key size, with
crypto-pqc-dataset. A reader of the `pqc` block tells the cases apart so:

| Case | `nist` object | NIST entry in `deadlines` |
|---|---|---|
| Certain date | `basis: exact` | its years |
| Inferred date | `basis: inferred`; `missing` names the unknown facts | the earliest years that could apply |
| Deprecated already | `status: deprecated` | no `deprecated_after` |
| Disallowed already | `status: disallowed` | no year |
| Known, and NIST gives no date | `status: undated` | none |
| Written before dates were per finding | absent, with the block's `status: vulnerable` | `NIST IR 8547`, superseded: do not show it as certain |

- A year is the last one before the change: `disallowed_after: 2027` is allowed
  through December 31, 2027.
- `deadline` is the earliest year of every source. On an algorithm NIST
  disallows already it is another source's, so read `nist.status` first.
- Show the entry's `citation` and `nist.url` with the dates.
- A hybrid or a finding that is not vulnerable has neither dates nor
  a `nist` object.

`pqc.Refresher` brings a stored block up to date when it is served, the same
way in `DecodeStoredReport` and `ComponentBlock`:

| Stored block | Served block |
|---|---|
| Current dataset, coherent | as stored |
| Older dataset, or a `nist` object that is absent, incomplete or contradicts the block | computed again from the finding's `metadata`; schedules of sources the dataset does not know stay |
| The metadata cannot replace the verdict | the stored verdict and `dataset_version`, with inferred NIST dates of its family, or no `nist` object when the family is unknown |
| Newer dataset | as stored; only NIST dates it cannot support are replaced |
| None | computed from `metadata` alone |

- A TLS finding that states no algorithm, suite, curve or size is read from the
  default groups of its library, by its `purl` or `dependency_info`. This needs
  a stored block: without one, nothing says the scan judged the defaults in use.
- A stored `classical` verdict also stays when the metadata gives none, for
  example an RSA finding whose key size was not stored.
- A field that decides the date and is not a string makes the date inferred.
- `Refresher.Specialize` gives the blocks of a finding that a conditioned value
  adds. A value that states another algorithm is assessed alone; the anchor's own
  family is not another one. For the rest, each block follows one rule. If the
  anchor's metadata, unmodified, still gives what the anchor's block says, the
  value's facts are assessed with it. If not, the block stays, unless the value
  states what the block rests on: a suite, or the curve, size or mode that
  decides for its family. The library's default groups count only when the
  anchor's block came from them.
- That rule compares what two blocks say, not their bytes. The `pqc` blocks need
  the same status, family, NIST basis and missing facts; the `classical` blocks
  the same status, family and, when both have it, `decided_by`. Not compared:
  the dataset version, superseded or incoherent NIST dates, other sources,
  reasons and citations, and NIST's years in a block of another dataset version.
  So neither an older nor a newer block counts as one that lost its evidence.
- A finding that keeps its anchor's block shows a verdict whose facts its own
  `metadata` may not have.
- One `Refresher` serves one report and assesses equal metadata once. It
  remembers only what the metadata gives; the stored block and the library are
  read for every finding.
- `sameClassicalRules` lets an older `classical` block be reused when both
  dataset versions have the same classical rules. Update it on a dataset bump
  only after you compare the rules; without an entry, older blocks are computed
  again.

## Next step

To build a new domain on reach, read [NEW_DOMAIN.md](NEW_DOMAIN.md).
