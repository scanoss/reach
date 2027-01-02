# Changelog

Notable changes to reach. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions are the
module's tags. Releases before this file are described by their tags and
pull requests.

## [Unreleased]

## [0.91.1] - 2027-01-02

### Fixed

- The NIST dates of an RSA key read its size from `keyLengthCapture`, the source text of the size argument. RSA-1024 with no other size is `disallowed`; it read `approved` until 2028. RSA from 2048 bits keeps its years, and `nist.basis` is `exact` instead of `inferred`. crypto-pqc-dataset is v1.9.1. A block stored with 1.9.0 is dated again when it is served, so no component needs mining again. The capture counts only when all of these hold:
  - every algorithm the finding names is RSA. It states no curve, cipher suite, certificate algorithm, signature algorithm or classical algorithm, and no parameter set but that same number;
  - `algorithmPrimitive` is `pke` or `signature`. Without a primitive the dates stay `inferred`;
  - `operation` is absent or `keygen`;
  - `materialType` is absent or a key;
  - the text is a plain decimal number, 1024 or more and a multiple of 8.

  If `keyLength` states another size, the dates are the earliest of the two and `inferred`. Findings without such a capture keep their dates, and no status, family or classical assessment changes.
- When `operation` or `materialType` is not a string, a date that rests on `keyLengthCapture` is `inferred`, since those fields decide whether the capture is the key's size.

## [0.91.0] - 2027-01-01

### Changed

- The findings format is 1.13: `InterimFormatVersion` and `FindingsSchemaVersion` are `1.13`. The only difference from 1.12 is the optional `pqc.nist` object. This corrects 0.90.0, which added the object and kept the format at 1.12. Reports from `1.0` to `1.12` are still read, and a stored 1.12 report that carries `nist` keeps it. No component needs mining again.
- Upgrade readers to this release before they receive 1.13 reports. A reader on an older release that checks the version, as `ValidateSchemaVersion`, `DecodeStoredReport` and `ComponentBlock` do, rejects them.

## [0.90.0] - 2027-01-01

### Added

- A finding's `pqc` block has a `nist` object that says what NIST states today about its own algorithm, curve and key size. `status` is `approved`, `deprecated` (already), `disallowed` (already) or `undated` (a known algorithm or curve NIST gives no date, such as X25519). `basis` is `exact`, or `inferred` with the unknown facts in `missing`. `url` is NIST's page. The object is optional. This release keeps the findings format at 1.12; 0.91.0 moves it to 1.13. A vulnerable block without it was written before this release, and its NIST dates must not be shown as certain.
- `pqc.ClassifyTLSGroups` and `pqc.ClassifyTLSDefaults` classify offered TLS groups and a library's default ones, each group dated by its own curve. `pqc.CurrentInLibrary` is `Current` for a finding whose library is known.

### Changed

- Each finding gets the NIST dates of December 30, 2026 for its own curve or key size, instead of its family's superseded 2030 and 2035: P-256 is disallowed after 2027, P-384 and RSA from 2048 bits are deprecated after 2028. The entry's `source` is `NIST Transition Timelines`, `deadlines` lists the soonest first, and `deadline` is the earliest of the current years. CNSA 2.0 dates, statuses, families and migration paths do not change. crypto-pqc-dataset is v1.9.0.
- A stored block is dated again when it is served, from the finding's stored metadata, if an older dataset wrote it or if its NIST dates are its family's or contradict each other. No component needs mining again. On a report of 3,615 distinct older findings this takes about 89 ms, against 33 ms before; findings with the same metadata are assessed once per report.
- When the metadata cannot replace a stored verdict, the status, family and other sources' dates stay, and the NIST dates become the inferred ones of its family, or none. A block that a newer dataset wrote keeps its verdict, `dataset_version` and other sources; only NIST dates it cannot support are replaced.
- A finding that states a TLS cipher suite and no algorithm is classified by the suite. Before, it had no `pqc` block unless the scan wrote one.
- `pqc.Refresher` brings the findings of one report up to date. `pqc.Classification` has a `NIST` field, so a literal without field names no longer compiles; `ToSchema` and `FromSchema` convert it to and from `schema.PQCClassification`.

### Fixed

- A stored TLS finding classified by its library's default groups keeps its `pqc` block when a newer dataset recomputes it. Before, the block was dropped. A suite, curve or size that the finding states rules the library's defaults out.
- `ComponentBlock` keeps the `pqc` and `classical` blocks that a findings report carries, so it gives a finding the same blocks as `DecodeStoredReport`. Before, it ignored them.
- A stored `classical` verdict stays when the metadata lacks what the verdict needs, such as the key size.
- A finding has no exact NIST date when a field that decides the date is not a string.

## [0.89.0] - 2026-12-31

### Added

- Each step of a Go call chain names the conditions its call runs under. `ExportChainNode.conditions` lists, outermost first, the `if`, `else`, `case` and `default` clauses that hold the call and the earlier `if` whose branch leaves the block (`after_exit`), with the text as written, its line, and `negated` when the call runs on the false outcome. The last step lists those of the crypto call. An empty list means the source has none; no list means the graph did not record them. Conditions never drop a route or change a verdict. An exit on `err != nil` is left out, since the code after it is the normal path. The interned callgraph schema is `6.19`.
- Go fragments carry `go_guards`, the conditions of each function, and `scan_metadata.go_guards`. The field is additive and the fragment schema stays `graph-fragment-1.43`: an older reader ignores it. Rebuild cached graphs for `graph-algo-go-24`; an older graph keeps its routes and serves them without conditions.

### Changed

- The stitch keeps one shared set of name-only Java candidates per name, arity and dependency scope, so a large application needs less memory. Exports do not change.

### Fixed

- A Go call on an element of a variadic parameter (`for _, c := range codecs` with `codecs ...Codec`, or `codecs[0].Encode()`) is typed, so it reaches the methods that implement the interface. Before, the route stopped there and a finding behind it read `unreachable`.

## [0.88.0] - 2026-12-30

### Added

- `schema.ClassicalAssessment` carries `decided_by`, so a report can record what decided a classical status that is no algorithm family (`TLS 1.0`, `null-cipher`). The field is optional and the findings format stays 1.12.

## [0.87.0] - 2026-12-29

### Added

- `configfile` reads configuration files into generic entries, each with its file, line, column, path and raw value; JSON and JSON with comments first. A file it cannot read is a warning, never an error, and a file nested too deep or with too many entries is refused.
- `configfile` reads OpenSSL, PostgreSQL and Apache configuration: sections and keys, and Apache sections as nested blocks.
- `configfile` reads nginx configuration: nested blocks and directives with no argument. Text nginx would refuse is refused, and the error names the offset, never the text.
- `configfile` reads certificates and keys in PEM and DER: structural facts such as OIDs, fingerprints, basic constraints and validity, with no signature check.
- The served classical block carries `decided_by`: the family, protocol version (`TLS 1.0`) or cipher suite property (`static-rsa`) that decided its status. `family` is unchanged.

### Changed

- An asset can say whether it was read from `code` or `config` (a configuration file, a certificate or a key); a config asset carries the `config_entry` it was read from and may have no line, and `schema.Origins()` lists every origin. Served blocks carry code assets only, and the rebuilt findings envelope marks every asset `code`. `InterimFormatVersion` and `FindingsSchemaVersion` are `1.12`; reports from `1.0` to `1.11` are still read. A consumer that validates with `ValidateSchemaVersion` rejects 1.12 reports until it updates to this release.
- crypto-pqc-dataset is v1.8.0: TLS cipher suites are classified by their components, static RSA suites read `deprecated` and `SHA-256d` no longer reads as SHA-1. A stored block mined by an older dataset is recomputed when served.

## [0.86.0] - 2026-12-24

### Added

- `codeform` also reads Python, Java, JavaScript, TypeScript, Rust, Ruby and C#. A fix to TypeScript source is found in the JavaScript compiled from it, and a formatter's quotes and trailing commas do not count as a difference. A minified file is `ErrMinified`. Forms of C, C++ and Go keep their hashes.
- `callgraph.LinkNative` joins the C and C++ graphs of one project by symbol
  name, so a walk back from a function reaches its callers in other
  directories and in the other language, also when the call is written through
  a macro. A name with several definitions is not linked.

- More than 200 more frameworks and libraries in the entry-point catalog, in Go, Rust, C, C++, Node.js, Python, Java and C#: serverless handlers, message consumers, job queues, CLI libraries, GUI toolkits, GraphQL servers, plugins and AI tools among them.
- Entry points the catalog alone cannot name:
  - Node.js: routes registered on an app another module creates or a function receives, React server actions, files started as workers or child processes.
  - Python: routes and commands registered on another module's app, WSGI and ASGI callables, Django middleware, entry-point groups of `pyproject.toml`, `__main__.py`.
  - Java: method references handed to a router (Vert.x, Javalin, functional routes of Spring), CDI observers, JVM agents, Lambda handlers without an interface, an instance `main`, and a method that implements an annotated interface of the application.
  - C#: overrides of a type outside the application, convention middleware, `Startup`, Lambda handlers, event handlers, WCF contracts.
- Catalog: the `supertype` shape for Node.js, `registration_call` for Java, `anchored` for file conventions.
- A Java method reference and a C# method group (`X += OnX`, `Task.Run(Work)`) are calls of the method they name.

### Changed

- A Java `@Override` of `java.lang.Object`, `Comparable`, `Iterator`, `Supplier` and other JDK types application code calls itself no longer reads as a framework entry point.
- The getters and setters of a type in the signature of a Java entry point are not dead code: the framework calls them.
- AspectJ's `@Before` and `@After` do not read as JUnit's.
- A packaged Python project or .NET library keeps its uncalled public functions as roots next to the command it installs.
- `codeform.Compile` pairs functions of one name, such as overloads, by likeness instead of reading only the first.

## [0.85.0] - 2026-12-24

### Added

- New package `codeform`: tells whether a file holds a function as it was before a commit or as the commit left it. `Compile` keeps hashes of what tells the two bodies apart, never source; `Judge` and `Combine` answer old, new, mixed, undecided or absent. Reads C, C++ and Go.

## [0.84.2] - 2026-12-23

### Fixed

- Route high-fan-out `interface_dispatch` and `name_only` call-graph expansions through synthetic dispatch hubs (`O(callers + targets)` instead of `O(callers * targets)`), suppress virtual dispatch on Java 0-arity `static` method references (JLS §8.4.8.2), preload Java bytecode `TypeHierarchy` before caller indexing, index `fragbuild` parent lookups in `O(1)`, and avoid quadratic `ambiguous` surface duplication in `graphfrag` stitching.

## [0.84.1] - 2026-12-22

### Fixed

- Route Go standard library callback `name_only` candidates through per-(component, stdlib package) hubs in `graphfrag` stitching, avoiding quadratic memory and CPU blowups on large Go dependency closures while preserving reachability, package-init, entered-component, and suppressed-edge semantics.

## [0.84.0] - 2026-12-22

### Added

- Python graph builders can link statically registered CPython extension methods to native functions and local callbacks with AddCPythonExtensions. Python graph algorithm advances to graph-algo-py-51.

## [0.83.0] - 2026-12-21

### Added

- C and C++ string-literal patterns accept `#include` contexts in `pattern-inside`
  and `pattern-not-inside`, and a `pattern-not-inside` may hold `patterns:` with
  its own `metavariable-regex`, as Rust cards write it. Older readers skip such a card.

## [0.82.1] - 2026-12-16

### Fixed

- Rust call frames and file metadata retain the Cargo package PURL when the library has a different name.

## [0.82.0] - 2026-12-16

### Added

- Cards can read the values they bind as data with `extract` and `for_each`,
  and fill typed metadata (`$VAR`, `$VAR.expr`). A reader without the keys
  refuses such a card as an unknown key, and skips it under `SkipBadCards`.

### Changed

- C# graphs preserve the declaring type when two conditional method headers
  share a body and resolve calls that omit trailing optional arguments when
  there is one matching declaration and no exact arity match. Rebuild stored
  C# graphs for `graph-algo-cs-5`.
- Under `callgraph.WithArgumentLiterals`, Python and Node call anchors carry
  `LITERAL` source nodes: the list or map an argument is and the literal each
  name in it holds. Such a fragment is stamped `graph-fragment-1.44`; off by
  default, and fragments built without it are unchanged and stay `1.43`.

## [0.81.0] and earlier

### Changed

- Node call graphs reuse cached return expressions when resolving factory
  members, reducing repeated traversal in large projects.
- Python external calls can carry an optional `receiver_alias` in
  `graph-fragment-1.43`. Older fragments omit this field.
- vulnreach can load selected language trees while retaining unclassified card files.

- cardmatch skips numeric and timestamp matching for plain YAML strings
  that cannot have those types, including dotted package versions.

- vulnreach decodes independent YAML card files in parallel while preserving
  rule order and error reporting. The default cardmatch loader stays serial.

### Fixed

- Resolve dispatch through factories with a single proven return type in Go,
  Python and Rust. Rebuild cached graphs for `graph-algo-go-23`,
  `graph-algo-py-50` and `graph-algo-rs-17`.
- Preserve Python bindings through parentheses and match Rust method calls
  against qualified patterns when the receiver type is known.

- callgraph (C#): retain calls with explicit type arguments, such as
  `Reader.Parse<T>(value)`, under the same method key as inferred calls.
  Link a static wrapper forwarding its `params` array directly to an
  unambiguous overload in the same class. Resolve an unqualified type
  declared in a namespace enclosing the caller's, such as `JsonTextReader`
  written in `Newtonsoft.Json.Linq`, when no other candidate declares it,
  and list those namespaces among a base type's candidates. Link a
  constructor written without `: base(..)` or `: this(..)` to the
  parameterless constructor its base class declares in the graph.
  `graph-algo-cs-4` requires re-mining stored C# graphs.

- graphfrag (Ruby): with `AmbiguousDispatchUnknown`, a path that depends on
  a single Ruby expression resolving to multiple internal methods now gives
  `unknown` with `ambiguous_dispatch`. A separate definite path still gives
  `reachable`. Stored fragments already carry the call positions.

- callgraph (Ruby): recognize a zero-argument method used as a receiver
  (`item.to_s`) when the same class declares it and no local shadows it.
  Rescue and pattern bindings no longer look like calls. Resolve relative
  constructors like `Codecs::Reader.new(data).parse` inside enclosing modules,
  including a receiver stored in an instance variable. Resolve relative
  calls like `Codecs::Reader.parse(data)` to a class method declared on a
  uniquely identified local class or module. `graph-algo-rb-11`;
  re-mine stored Ruby graphs for these edges.

- graphfrag (Ruby): stitch Ruby external calls from subdirectories (stripping the caller's
  directory package before matching `RubyExports`), local-variable constructor receivers
  (using `ResolvedReceiverType`), and cross-component `Class.new` calls falling back to
  `Class#initialize`. Analysis only: stored `graph-algo-rb-10` graphs are unchanged.

- callgraph (Node): find methods on instances constructed through a shared
  namespace in a root scan, and on instances stored in a field of a local
  factory result. `graph-algo-node-23`; re-mine stored Node graphs for these
  edges.

- callgraph (C++): a file whose preprocessor conditional splits a statement (cpp-httplib's
  `#ifdef … } else { … #else } else { … #endif`) is read from its reparse with the conditionals
  blanked, as C files are; functions only in the blanked `#else` branches are kept from the file's
  own tree. Before, every function after the error lost its namespace and class
  (`(Server).listen` for `httplib::Server::listen`), so calls into it did not link and httplib
  advisories read unreachable or unknown. `graph-algo-cpp-10`; stored cpp-9 graphs must be mined
  again.

- graphfrag: a Rust method call the project's graph left untyped is typed at the stitch from
  what its receiver holds, read in the dependency that built it: the link before it in a
  chain (`Client::builder().redirect(..)`), or the value the nearest earlier call bound to
  its local (`let client = client.build()?; client.execute(..)`), typed by that function's
  declared return type through `Result`, `Option`, `Box`, `Arc`, `?` and
  `impl Future<Output = T>`, in the module that declares it. One method of that name on that
  type is an exact edge: xh 0.9 reaches hyper 0.14.4's chunked decoder (RUSTSEC-2021-0079)
  and h2 0.3.1's stream reset (GHSA-8r5v-vm4m-4g25) through reqwest's blocking client.
  A trait, two methods, a type two modules declare, or a local another call binds to a
  type that also has the method keeps the call name_only (unknown); a value nothing types
  keeps none. A crate-root caller's untyped calls (`main`) now find their name_only
  candidates too. Analysis only: the graphs are unchanged.

- cardmatch: in `scanoss-cards/4` files, a hand card whose pattern holds a key or value this
  reader does not know fails at load, so `SkipBadCards` leaves it out. It used to fail `Match`
  for the whole language. `/3` files are unchanged.

- vulnreach: a C or C++ card target's `file` is a hint. When no function of the target's name is
  in that file, the copy's one definition of the name resolves: sqlite vendored as the
  `sqlite3.c` amalgamation for a card's `src/main.c`, libpcap 1.9.0's `pcap_offline_filter` in
  `pcap.c` for a card's `bpf_filter.c`. A C++ name the card qualifies differently from the graph
  (`httplib::stream_line_reader` for `httplib::detail::stream_line_reader`, a missing namespace)
  resolves leniently when one function matches. A name defined in two places (a static of two
  files, a method of two classes) stays unresolved. Resolution runs where the verdict is
  computed; no graph changes.

### Added

- vulnreach: npm cards can use `arg_value.property` with a positional `index`
  to check explicit boolean options on direct literal calls. Missing or
  ambiguous options remain undetermined. Existing keywords are unchanged.

- graphfrag: set `SelectorCall.CollectSites` to inspect direct calls into a function
  separately, including repeated calls on one line. `SelectorValues.Sites` keeps up to
  256 reachable or ambiguous calls and `SitesTruncated` flags any overflow. Existing
  selectors and stored fragments are unchanged.

- vulnreach: dependency code a framework calls itself (the embedded server Spring Boot
  starts, actuator's metrics filter, the handler of an aiohttp static route) is an entry
  point once the application starts the framework. The entry-point catalog lists it in a
  file's `dependency_entries` (functions, `when_called`, `when_present`); the stitch roots
  it with `graphfrag.StitchOptions.ActivatedEntries` (`appreach.RunConfig.ActivatedEntries`),
  after the application's own entries. Analysis only: the graphs are unchanged.

- callgraph: `WithFlowReturns` adds flow nodes to Python and JavaScript/TypeScript
  argument and return sources. Without the option the graph is unchanged.
- cardmatch: flow cards follow a value across functions and files in Python and
  JavaScript/TypeScript (`Finding.Flow`). The walk is capped; a sink cut by a cap is
  reported with `Finding.FlowTruncated` only if the source can still reach it.
- cardmatch: a flow finding records the finding it started from in `Finding.Source` (rule,
  place, captured values, metadata), and its sink step names the matched call (`FlowStep.Call`).
- cardmatch: `Assets.ReadsFlowTrees()` reports whether a loaded ruleset has flow cards, so a
  caller builds flow trees (`callgraph.WithFlowReturns`) only for those rulesets.
- cardmatch: `scanoss-cards/4` card files add `flow:` cards (Python and JavaScript/TypeScript),
  `first_of:` alternatives, `receiver: false` and TypeScript casts in argument patterns. A flow
  card this reader cannot run is skipped and listed in `Skipped()`; `/3` files match as before.
- callgraph: a contract parameter can have the role `returned` (the call returns that
  argument's value) or `callback` (the library calls the function passed there). The call
  graph and the cross-file flow walk read both; contracts without them are unchanged.
- vulnreach: `affected.Compare(eco, a, b)` and `affected.Prerelease(eco, v)` export the
  version ordering `Contains` uses (semver, PEP 440, Maven), so a caller can rank a card's
  listed versions the way its ranges read them. Both fail for `GitHub`, which has no ordering.
- vulnreach: `pkg:github` components (C and C++). `affected.ParseEcosystem("github")` is
  `affected.GitHub`, whose versions have no ordering: a card lists each affected version (a
  point interval `{introduced: v, last_affected: v}`) and the rule-level `versions` names the
  universe it classified. A version in the universe and not listed is `not_affected`; one
  outside it is `unknown`, never not affected. Cards gain target `file` (the defining file in
  the upstream repository) and `vuln.git_ranges` (provenance), and load from
  `cards/c/github/...` and `cards/cpp/github/...`. Existing ecosystems are unchanged.
- vulnreach: C and C++ targets resolve by link name or qualified name (with optional
  `#arity`) and the upstream `file`, matched by path suffix at a directory boundary, so a card
  resolves wherever the component's copy sits (the repository, a vendored
  `third_party/lz4/lib`, a graph built from `lib/`). `AnnotatePaths` and
  `Input.UpstreamPaths` take an exact fragment-file → upstream-file map (a SCANOSS match's
  `OssFilePath`) that decides the files it maps. Targets without `file` resolve as before.
- vulnreach: C and C++ calls link by symbol name across the closure (graphfrag
  `StitchOptions.NativeLink`, set by `Analyze`). A call the graph keyed in the caller's own
  directory (`myapp/src.LZ4_decompress_safe`, `app.(zz).free_decode`) joins the closure's
  definitions of its C link name or C++ qualified name; file-scoped statics never link.
  Several definitions are ambiguous edges: a target reached only through one is `unknown`
  with the new reason `ambiguous_symbol` (`appreach.ReasonAmbiguousSymbol`). A call through a
  function-like macro expands one level with `Input.NativeMacros`, which
  `cpreproc.FunctionMacros` and `cpreproc.FunctionMacrosInDir` read from source.
  `graphfrag.NativeLinkName` is the link-name reader the target resolution uses. Stitch-time
  only: no graph algorithm id changes.
- vulnreach: C++ links by more than a symbol's name (graphfrag `stitch_native_cpp.go`). An
  unqualified call reads through its file's using declarations and directives, a qualified one
  also inside an inline namespace and through the class's bases; a smart pointer's `->` calls
  the pointee class. A call joins the overload its argument count selects (read off the call
  site, as C and C++ graphs key no arity), and the builder's link from the declaration holding
  an overloaded name to an overload of another parameter count is replaced by links from the
  calls that pass that many arguments. A call on a class reaches the override in every class
  of the closure derived from it (cross-fragment class hierarchy analysis, `interface_dispatch`
  edges). Constructing an object reaches its class's and bases' destructors (RAII). C++
  fragments now carry their classes' bases as `supertypes` (callgraph `CallGraph.CPPBases`).
  The C++ algorithm id moves to graph-algo-cpp-7 (graph-algo-cpp-6 shipped in v0.66.0): stored
  C++ graphs are stale and must be mined again. C graphs are unchanged. `Fragment.CPPUsings` holds a C++ fragment's using declarations from
  its imports.

- C and C++ graphs: a function whose address is taken (a table of handlers, a callback
  argument, an assignment, a return; `&f`, `ns::f`, `&C::m` in C++) and that the graph does
  not declare is an external call from the function that names it, or from the file's
  `<varinit:file>` for a file-scope initializer, keyed as a call of the name would be and marked
  `kind: "address_taken"` (graph-fragment-1.42). `static decoder_fn table[] = {
  LZ4_decompress_safe };` now reaches lz4. C++ graphs also gain the reference edges C has had
  since graph-algo-c-2, to project functions included. Names a file declares as macros,
  enumerators or variables, data members, `std::` names and the C library's objects are left
  out. Algorithm ids move to graph-algo-c-5 and graph-algo-cpp-6: stored C and C++ graphs are
  stale and must be mined again.
- Go standard library graphs (pkg:golang/stdlib): a tree declaring `module std` (GOROOT/src,
  mined without the default exclusions, without src/cmd) names its packages as importers spell
  them (`net/mail`, not `std/net/mail`), and an import of vendored golang.org/x code resolves to
  `vendor/golang.org/x/...`, as the go command resolves it. Mining-time, but no stored graph
  changes (no graph of a `module std` tree existed), so no graph-algo id changes: a standard
  library graph carries the Go algorithm current when it is mined.
- vulnreach: a call chain frame carries the call that leaves it, as the crypto chains do:
  `call_site_line`, `parameters`, `argument_expression`, `resolved_value` and
  `entry_declared_type`, and the card conditions judged on that call (`conditions`: the value
  passed and the outcome it gives). An `arg_value` result lists the calls it read (`sites`).
  A chain carries its `root_kind`. `AttachExcerpts` adds the source around each frame's call
  (`excerpt`, or `excerpt_unavailable`) from local source directories. All fields are
  additive; verdicts and graph algorithm ids do not change. graphfrag: `SourceExcerpts` (the
  excerpt reader crypto-finder used), `ExportParameters`, `Result.RootKind`, and
  `CallFrame.EntryLine`, the line of the call into a frame also when its edge kept no
  arguments.

### Changed

- vulnreach: a chain that reaches a target whose card conditions are decided not met is
  `conditional` (reason `conditions_not_met`), no longer `unreachable`. `unreachable` now
  means no target is reached (or the dependency is never entered). A condition the analysis
  reads wrong, or one a card states too narrowly, can no longer clear an advisory. Verdicts
  are computed at analysis time only, so graphs need no re-mine.

### Fixed

- Python: the body of an `if __name__ == "__main__":` block is now its own
  function `<main>`, rooted as `main`, instead of part of `<module>`. Code
  there runs when the file is the script, not when another module imports it,
  so a chain through an imported module no longer starts in its `__main__`
  block. Reading a property (`@property`, `functools.cached_property`,
  aiohttp's `@reify`) is now a call to its getter, as Python runs it:
  `request.http_range` in aiohttp's `FileResponse.prepare` reaches
  `BaseRequest.http_range`. An attribute read becomes a call only when it
  resolves to a property getter of the project. The Python graph algorithm id
  is now `graph-algo-py-47`.

- callgraph: a Node module that defines one export per file of its own directory, in a
  `fs.readdirSync(dir).forEach(..)` loop whose getter requires the file (body-parser 1.0–1.11),
  exports each file's module under its base name: `bodyParser.json()` reaches
  `lib/types/json.json` (GHSA-27r3-jxmh-p828 read unreachable). A function object handed to a
  call is a namespace whose written members are not handed over: loading lodash no longer
  reaches every lodash function through `lodash.trim = trim` and `mixin(lodash, ..)`
  (GHSA-35jh-r3h4-6jhm read conditional with `_.template` never called). Mining-time: Node graph
  algorithm id graph-algo-node-22 (re-mine npm graphs). Found by the 2026-12-11 exploratory run
  on snyk-labs/nodejs-goof.
- callgraph (C, graph-algo-c-6): a function that reads a file-scope table of function
  pointers or structs references every function the table's initializer names (and those of
  each table it names), so a call through the table reaches them inside a dependency.
  libpcap 1.9.0 CVE-2019-15165 (`(*check_headers[i])(...)` to `pcap_ng_check_header`) read
  unreachable. A stored graph-algo-c-5 graph must be mined again.
- callgraph (Rust, graph-algo-rs-16): an async HTTP client's request reaches its connection
  code. Item-level macro bodies that parse as items are read (hyper's `cfg_feature!`); building
  a value of a type the crate implements Future or Stream for references its `poll` or
  `poll_next`; a `pub(crate) use` re-export keys a receiver in the declaring module; match
  arms, fields behind `Arc`/`Box`, returns through a re-exported path, and same-file return
  types are typed. hyper 0.14 RUSTSEC-2021-0079 and h2 0.3 GHSA-8r5v-vm4m-4g25 read
  unreachable from a `reqwest::blocking::Client`. A stored graph-algo-rs-15 graph must be
  mined again.
- callgraph: a Node package whose "exports" sends `require` to a bundle in dist/ and `default`
  to its sources, and whose "main" lies in dist/, published the bundle as its entry, so
  `require('axios')`, `import axios from 'axios'` and `axios.get(..)` reached nothing under
  `axios/lib/` (axios 1.x). The client's and the mining service's skip patterns read dist/
  when the manifest loads from it (`skip.NodeEntryBuiltOutput`), which node-20's entry choice
  had assumed skipped. The first condition target outside the built output that the build
  parsed is the entry now; `skip.InBuiltOutput` reports a package-relative path in dist/ or
  build/. Mining-time: Node graph algorithm id graph-algo-node-21 (re-mine npm graphs). Found
  by the npm executable oracle (6 axios false negatives, GHSA-jqh4-m9w3-8hp9 and
  GHSA-xj6q-8x83-jv6g).
- callgraph: a C++ function handed to a constructor has a caller (graph-algo-cpp-9). `new
  T(f, d)`, `new T{f}`, `T{f}` and `T t(f, d)` (which tree-sitter reads as a function
  declaration) dropped the reference, so a handler a thread pool runs from `new
  Task(read_func, arg)` read a definite `unreachable` (ehttp 1.0.6, CVE-2023-52266). A
  file-scope initializer is read in every value position (`static auto t =
  std::make_unique<T>(f)`). Stored graph-algo-cpp-8 graphs must be mined again.
- vulnreach: a C++ call on a receiver whose class is written other than fully qualified no
  longer reads as unreachable (reach#131 shipped in v0.68.0). The native link pass reads the
  class a call names in the caller's enclosing namespaces and through its file's using
  declarations and directives (`using zz::Codec; Codec* c; c->decode()`, `using namespace zz;`,
  a reference, `std::unique_ptr<Codec>`, a call inside `namespace zz { ... }`), then
  dispatches to the overrides as for `zz::Codec*`. A receiver written as a type alias
  (`using Src = zz::Codec;`, `typedef zz::Codec Src;`) is typed as the aliased class by the
  builder (graph-algo-cpp-8: stored C++ graphs are stale and must be mined again). A method
  call on a class the closure knows by no name (a template parameter, a type the graph could
  not resolve; std's classes excepted) joins every closure method of its name as ambiguous
  candidates: a target reached only through them is `unknown` (`ambiguous_symbol`), never
  unreachable.

- vulnreach: a card's `vuln.git_ranges` events (`introduced`, `fixed`, `last_affected`,
  `limit`) may be lists of commits, as the vuln_rules generator writes them (an OSV range can
  carry several events of a kind); a plain string still reads as one commit. Every generated
  C/C++ card was invalid before (`want a string, got a list`), so reach reported it `no_card`.
- vulnreach: a `{versions: [...]}` affected item requires quoted version strings, as the
  rule-level `versions` does; a bare `1.10` is a YAML number that read back as `1.1`.
- Go (stitch only, no graph-algo change): the standard library is a dependency of every Go
  module of a closure that pins pkg:golang/stdlib. No go.mod requires it, so neither a request's
  edges nor recorded ones named it, and a vulnerable standard library function reached only
  through a dependency read unreachable once its graph is served. A call into a standard library
  function that calls back (the stdlib callback catalogue) keeps its callbacks as name_only
  candidates also when the closure holds the standard library's graph, which cannot name a
  method of the code calling it: a dependency's `ServeHTTP` handed to `net/http` read
  unreachable with the graph, unknown without it; it reads unknown with it too.
- Go (graph-algo-go-22, re-mine needed): a function value converted to a named function type
  was a call of the function that converts it: go-20 gave every call argument naming a function
  a reference edge, and a conversion `gopacket.DecodeFunc(decodeARP)` is written as a call. Every
  decoder gopacket/layers registers in init read reachable from any use of the package
  (GO-2026-6122: 5 oracle true negatives read unknown). A value converted to a type the module
  declares with methods is now linked from those methods (`(DecodeFunc).Decode` calls it), so it
  is reachable when a dynamic call dispatches to the type: `gopacket.NewPacket` still reaches the
  decoders through `Decoder.Decode`. A conversion to a type of another module, or to one without
  methods, and a value passed to a function keep the edge from the function that passes it.
  `GraphAlgoVersionGo` is graph-algo-go-22; a stored go-21 graph must be mined again.
- Go (stitch only, no graph-algo change): package initializers ran for any package an edge
  entered, also one the program never imports. A name_only guess (`.Close()` on an unknown
  receiver) lands on every method of the name in the closure, so it entered runc's CLI
  `package main`, whose `<varinit:start>` holds a urfave/cli `Action` body, and GO-2021-0070,
  GO-2022-0452, GO-2021-0105, GO-2022-0775 and GO-2022-0803 read unknown (oracle: 21 tests).
  The stitch now reads each Go fragment's import specs (graph-fragment-1.32+, kept when a
  served graph is decoded) and runs the initializers only of packages in the import closure of
  the root's packages; a dependency's `package main` is never in it. A closure with a Go
  fragment that records no imports keeps every initializer, as before. cosmossdk.io/math
  GO-2024-3279 still reads reachable: the program imports it.
- Go (stitch only, no graph-algo change): the standard library callback catalogue was keyed
  by package, so every call into `encoding/binary`, `encoding/base64`, `encoding/hex`,
  `encoding/pem`, `encoding/csv`, `errors` or `sort` gave name_only edges to every `Read`,
  `Write`, `Close`, `Error` or `Less` of the program. `binary.BigEndian.PutUint16(b, v)` takes
  bytes and calls nothing back. Those packages now call back only from the functions that take
  the value they call: `binary.Read`/`Write`/`ReadUvarint`/`ReadVarint`, the `NewEncoder`/
  `NewDecoder` of base64, base32 and hex, `pem.Encode`, the csv reader and writer, `errors.Is`/
  `As`/`Unwrap`/`Join` and `sort.Sort`/`Stable`/`IsSorted`/`Reverse`. go-proxyproto
  GHSA-xcf7-q56x-78gh: a package variable's `PutUint16` no longer leads to `(*Conn).Read`
  (oracle: 6 tests back to unreachable).
- Node: a deep specifier written with the file's extension (`require('qs/lib/parse.js')`, and
  every deep ESM import, which must carry it: `import parse from 'qs/lib/parse.js'`) joined
  nothing in the dependency, whose graph keys the module without the extension
  (`qs/lib/parse`), so the call read unreachable. The stitch retries such a call with the
  extension dropped when the written target names nothing (a module kept apart from a sibling
  of the same stem keeps its extension in its key, so the written form is tried first).
  Stitch-time: stored graphs are unchanged, no graph algorithm id changes.

- Node: three library shapes an executable oracle (package tests run against the installed
  library, coverage compared with the verdict) found read unreachable while the tests ran the
  function. Node graph algorithm id `graph-algo-node-20`; mining-time, so Node graphs re-mine.
  - A package whose "exports" sends the condition Node takes first to a bundle the build skips
    as built output (axios: `require` is `dist/node/axios.cjs`) published no export: the first
    condition target the build parsed is the entry (`default` is `./index.js`). axios's default
    export, `bind(Axios.prototype.request, context)`, now joins `require('axios')(..)`,
    `axios.get(..)` and the ESM import.
  - A package without "exports" publishes every file the build parsed, not only its entry,
    directory indexes and relative loaders: `require('robots-txt-guard/lib/patterns').path(..)`
    joins `exports.path = function makePathPattern`. Only keys that differ from the declaration
    are listed (+18% exports on mathjs, unchanged on axios and mysql2; build time +3-10%).
  - A call of a member of a parameter that no argument names (`conn._handle(p)`, in the
    function that takes `conn` or a closure inside it) reaches what that function writes into
    the member (`conn._handle = handle`): mysql2's `enableCompression` reaches
    `handleCompressedPacket`.

- Java: a `java.lang` type used without an import resolved to the file's own package, or to
  its first on-demand import, as an exact call: `throw new IllegalArgumentException(..)` in
  package `demo` called `demo.(IllegalArgumentException).<init>#1`. Every compilation unit
  imports `java.lang.*` (JLS 7.3), so the call now keys on `java.lang`, and so do static calls
  such as `Math.max`, `System.arraycopy` and `Integer.parseInt`. A type of the file's own
  package, declared in the same unit (nested included) or in another file, still shadows it.
  Java graph algorithm id `graph-algo-47`.

- Java: a `static final` constant inherited from a superclass or interface in scanned source
  did not resolve as a call argument (`new SecretKeySpec(b, KEY_ALG)` in a subclass of the
  type declaring `KEY_ALG` passed the bare name). It now folds to the literal like a
  constant the class declares, the nearest supertype first; a field the class declares
  itself still shadows it, and a private one is not inherited. Java graph algorithm
  `graph-algo-46`.

- Go: a file a `//go:build` line excludes was scanned, and a function it declares under the
  same name as a built file was merged with it. The merged body's calls were all read in
  one file, so a finding carried the other file's location and text, and the built
  variant's own finding could be lost. A file whose constraint is false for every toolchain
  the module's `go` directive allows (`//go:build !go1.20` in a `go 1.23` module) is now
  skipped. Variants the scan cannot decide (GOOS, GOARCH, custom tags, newer releases) each
  stay a declaration of their own file, reached through the name as C's `#if` bodies are.
  Go graph algorithm id `graph-algo-go-21`.

- C and C++: a function defined in both branches of an `#if` (or in two backend files) was
  reached only in its first body. A call or a reference such as a dispatch table names the
  first declaration, and the other body, often the real implementation behind an
  `#ifndef HAVE_X` stub, had no caller, so its findings read `unreachable`. The first
  declaration now has an exact edge to every other body of the name, so a caller reaches
  each of them, from another component too. A C++ overload of the same arity is reached the
  same way; before, it had no caller. Graph algorithm ids: `graph-algo-c-4`,
  `graph-algo-cpp-5`.

- Node: an express application that only routes (`app.get('/x', (req, res) => res.send(req.query.q))`)
  or mounts middleware (`app.use(express.static('public'))`) read qs's GHSA-hrpp-h998-j3pp
  `unreachable`, although express's router installs its query parser, which calls `qs.parse`,
  for every request it handles. express builds `app.get` and the other route methods in a loop
  (`methods.forEach(m => { app[m] = function () {..} })`) and copies them into the application
  with merge-descriptors (`mixin(app, proto)`), and the graph followed neither: `express().get`
  had no export, and the stitch fell back to the functions named `get` (getters that only
  throw). The graph now follows:
  - an object named by a chain of assignments (`var app = exports = module.exports = {}`), so
    `this.lazyrouter()` in `app.use` reaches `app.lazyrouter`;
  - `this` in a function written through a computed key (`app[method] = function`);
  - mixins (merge-descriptors, utils-merge, setprototypeof, object-assign, `Object.assign`,
    `Object.setPrototypeOf`): a member of the target is also a member of each source;
  - a write through a computed key whose key is unknown, as a fallback for a member read on that
    same object that nothing else answers. Exports list those functions under `[*]`
    (`express.(default()).[*]`), and a stitch reads it for a member call no export names.

  The chain is `app/index.<module> > application.<anonymous>@473 (app.get) > lazyrouter >
  middleware/query.query > query@39 > qs/lib/parse.exports`. An application that loads express
  but never creates an app stays `unreachable`. One that creates an app reads `reachable` even if
  it never listens, because the graph does not tell `app.get('env')` (a settings read) from
  `app.get(path, fn)` (a route). The Node graph algorithm id is now `graph-algo-node-19`;
  stored npm graphs must be mined again.
- Node: an application that only requires express read qs's GHSA-hrpp-h998-j3pp `unreachable`
  although `express.urlencoded({ extended: true })`, `bodyParser.urlencoded(..)` and
  `bodyParser()` reach `qs.parse`. That verdict is unsound: `unreachable` claims every route
  was in the graph. Four gaps, all fixed:
  - A variable assigned an unknown value on one path and a known function on another
    (`var queryparse = qs.parse; if (..) queryparse = options`, a parser cache
    `var mod = parsers[name]; .. mod = require('qs')`) now holds the known one. It held
    nothing, so the call through it had no edge.
  - body-parser defines each parser export with a getter a factory builds
    (`get: createParserGetter('urlencoded')`), which loads the module through a `switch` on
    the name. A call passing a string literal is now read with that string bound, so
    `body-parser.urlencoded` is the urlencoded parser alone. Before, it was no export.
  - depd's `deprecate.function(fn)` and `util.deprecate(fn)` are now read as `fn`, so
    `bodyParser()` joins `bodyParser`. Wrapping no longer counts as calling: before, loading
    body-parser reached every parser.
  - Exports now list a member whose value is another package's under that package's public
    path (`express.urlencoded` is `body-parser.urlencoded`). They also list the exports of
    an entry module that is another module (`module.exports = require('./lib/express')`)
    under the package's own specifier.

  Separately, the stitch now treats an exact call into a dependency that resolves to nothing,
  and whose name that dependency does not declare, differently. Its candidates are the
  functions of that name in the dependency's own closure, so on a stored graph a finding
  behind such a re-export reads `unknown` (`unresolved_dispatch`) instead of `unreachable`.
  The Node graph algorithm id is now `graph-algo-node-18`; stored npm graphs must be mined
  again.

- Go: a handler passed to a catalogued registration call (`http.HandleFunc("/x", h)`, also
  `http.Handle("/x", http.HandlerFunc(h))` and a method value) got a reference edge from the
  registering function under v0.60.0's function-value rule, so its chains started at `main`
  instead of at the handler as a `framework_entry`. A registration call is left to the entry
  catalogue again; a function value passed to any other call keeps its edge. Reachability is
  unchanged. The Go graph algorithm id stays `graph-algo-go-20`: no graph was mined with
  v0.60.0.

- Go: three paths a program runs had no edge, so what only they reach read
  `unreachable` although it runs (the executable oracle's `reach_miss` rows
  on reach v0.59.1):
  - A dependency package's initializers (`func init()` and package variable
    initializers) run in every program that uses the package, but nothing
    called them (cosmossdk.io/math GO-2024-3279: its init runs
    `LegacyDec.Quo`, 11 tests). The application stitch now leads every edge
    that enters a Go package from outside it to that package's initializers,
    in the same edge kind. No graph change.
  - A function or method value passed to a call the graph does not know
    (`api.Compiler().Defer(cht.commit)` in gnark GO-2023-2333, `reg(job)`)
    gave the function no caller: only catalogued callback APIs did. Any call
    argument that names a function, or a method of a value of a type the
    package declares, is now a reference edge from the function passing it.
  - A local bound from a package variable (`config := DefaultConfig`), a call
    on a package variable, and a local bound from a function with named
    results (`(cfg *FulcioConfig, err error)`) were untyped, so their method
    calls linked nothing (fulcio GO-2026-4311 `Load` -> `prepare` ->
    `GetIssuer`). They take the declared type now.

  The last two change Go graphs: the Go graph algorithm id is now
  `graph-algo-go-20`; stored Go graphs must be mined again.

- Node: two ways of handing a function over had no edge, so what only they
  reach read `unreachable` although it runs (axios 0.21's request path to
  `utils.trim`: an application calling `axios.create(..).post(..)` read the
  advisory on it `unreachable`). A function written in the array literal a
  variable is declared with, and read back as a call argument through
  `shift`, `pop`, `at`, `find` or `findLast` (`var chain = [dispatchRequest,
  undefined]`, `promise.then(chain.shift(), chain.shift())`), is now reached
  by the function that passes it. A method call that names no function of
  the package (`req.send()` on an `XMLHttpRequest`) now hands over the
  functions the same body wrote into the receiver's members
  (`req.onreadystatechange = function handleLoad() {..}`), as passing the
  object as an argument already did. The Node graph algorithm id is now
  `graph-algo-node-17`; stored npm graphs must be mined again.

- Go: a call to a pointer-receiver method of a dependency on an addressable
  value (`var p T; p.M()`, `c := T{}; c.M()`) joined nothing and its targets
  read `unreachable`; the stitch now retries a typed Go call that finds no
  target under the other receiver spelling (`(T).M` and `(*T).M`), as Go's
  automatic addressing and dereferencing do. Also fixes `p.N()` through a
  pointer for a value-receiver `N`. No graph change.
- Go: a method the standard library calls back through one of its
  interfaces (`io.Copy` into `Read`, `json.Unmarshal` into `UnmarshalJSON`,
  `fmt` into `String`, `sort.Sort` into `Less`, `http.Serve` into
  `ServeHTTP`, ...) had no caller in any graph, so the targets it calls read
  `unreachable` although they run. A Go call into a standard library package
  that calls back now takes, as `name_only` candidates, the methods of the
  interfaces that package calls (by name and parameter count) in the caller's
  component and its dependency closure. A `name_only` edge is never
  traversed: such a target reads `unknown` (`unresolved_dispatch`), never
  `unreachable`. The values passed are not tracked, so any reached call into
  those packages makes the methods candidates. No graph change.
- Go: a call whose receiver only a producer's declared result types
  (`u, _ := d.indirect(v); u.UnmarshalJSON(data)`, as encoding/json and its
  forks write it) and that lands on an interface's method is now linked to
  the interface's implementations. Interface dispatch was expanded before the
  pass that types such receivers ran, so the call stopped at the interface's
  method, which has no body (go-jose's json fork into
  `JsonWebKey.UnmarshalJSON`). The Go graph algorithm id is now
  `graph-algo-go-19`; stored Go graphs must be mined again.

### Added

- cryptoreach: every served finding (`ComponentBlock`, `DecodeStoredReport`
  and conditioned-rule values) carries `classical`, its classical security
  from the PQC dataset (`status`, `family`, `reason`, `citations`, `missing`,
  `dataset_version`), beside `pqc`. A stored block mined by the same dataset
  version or a newer one is served as mined; an older or missing one is
  recomputed from the metadata. MD5 reads `broken` with its sources; an RSA
  key with no `keyLength` or `materialSize` reads `unassessed` with
  `key_bits` missing. `cryptoreach/pqc` gains `ClassicalAssessment`,
  `ClassifyClassical` and `CurrentClassical`. crypto-pqc-dataset is v1.6.0.
- cryptoreach/schema: `CryptographicAsset.Classical` (`classical` in the
  interim report, schema `1.11`), an asset's classical security from the PQC
  dataset: `status` (`broken`, `deprecated`, `acceptable`, `unassessed`),
  `family`, `reason`, `citations` (`document`, `section`, `url`), `missing`
  facts and `dataset_version`. `InterimFormatVersion` and
  `FindingsSchemaVersion` are `1.11`.
- vulnreach: the application request/response contract of the vulnerability
  reachability API (`Request`, `NewPlan`, `Plan.Run`, `Response`,
  `DependencyDTO`, `InfoCode`), the vuln counterpart of cryptoreach's
  application contract. See "Application endpoint contract" in
  docs/VULNREACH.md.
- vulnreach: a card on a dependency that no code of the closure calls into
  is `unreachable` with reason `dependency_not_entered`, also when the card is
  partial or some targets are missing from the graph. Before, it was
  `unknown/partial_card` even for a package the application never imports.
  The rule is off when any component of the closure has no graph.
  graphfrag gains `StitchOptions.EnteredComponents` and `Result.Entered`,
  and appreach gains `RunConfig.EnteredComponents`.
- Java: three more argument shapes resolve to the values they hold, so a
  call such as `Mac.getInstance(x)` can be named when `x` is not a literal:
  - A getter of a field a constructor sets from a parameter, read on an
    object whose every construction the graph holds. Example: a subclass
    passes the name up with `super(id, jcaName)` and static factories build
    it with literals, so `getJcaName()` inside the subclass holds every
    value those factories pass. Constructions through `this(...)` and
    `super(...)` chains count, also across files. The fold leaves the call
    unresolved when a construction passes a value it cannot resolve, when a
    class involved has a public or protected constructor (code outside the
    graph could build or subclass it), when a subclass overrides the getter,
    or when two constructors of one class have the same arity.
  - An enum accessor returning a field every constant sets from a literal,
    read on any value of the enum (`alg.getJcaName()` for an `Alg alg`).
    The value set is the one over all constants; a specific constant
    (`Alg.HS256.getJcaName()`) still gives that constant's value.
  - A string concatenation whose every `+` operand is a literal, a constant
    or one of the above: `"PBKDF2With" + prf.getName()`. The values are the
    product of the operands' sets, up to 16. `"A" + "B"` now reads as
    `"AB"`.

  One value takes the shape a folded constant has. Several take an EXPRESSION
  node with no sources whose `may_values` holds the sorted set, with
  `may_values_exhaustive`. graphfrag's selector walk (`StitchOptions.SelectorCalls`)
  serves each value of such a set as a variant, both where a caller passes it
  and where the call itself receives it, and `graphfrag.ExactValueSet` reads
  the set. The walk serves a local every assignment of which is a literal
  (any ecosystem's exhaustive `may_values`) the same way. cryptoreach/conditioned's `NewPlan` takes a generic finding with
  such an argument as an anchor. A set caps at 64 values. The Java graph
  algorithm id is now `graph-algo-44`.

### Fixed

- Java: the value sets of a getter, an enum accessor and a concatenation
  (graph-algo-44) resolve in three more shapes real libraries use. The Java
  graph algorithm id is now `graph-algo-45`.
  - A class with two constructors of one arity (`Signer(String id, String
    jca, byte[] key)` and `Signer(String id, String jca, String key)`). A
    construction or a `this(...)`/`super(...)` call names only its arity, so
    it counts for every overload of that arity, except one a string literal
    argument rules out (the parameter's type is a class of the graph). Before,
    any such overload left the getter unresolved.
  - An enum constant passing `null` for the field: `null` is one of the
    accessor's values (`alg.getJcaName()` over a table with a `NONE(null)`
    constant). A concatenation with such a set stays unresolved. Before, one
    such constant left the whole set unresolved.
  - An enum nested in a class and named by its simple name there
    (`kdf.name()` for a parameter `Kdf kdf` of `Encoder.Kdf`). The call's
    target named the enum without its enclosing class, so no constant was
    found.

  A class with a variadic constructor now leaves the set unresolved: a call
  of another arity may run it, which the fold read as no construction at all.

- Java: a bean a DI container creates is no longer unreachable from its
  constructor. No application code calls the constructor of a Spring
  `@Component` (or `@Service`, `@Repository`, `@Controller`,
  `@RestController`, `@Configuration`, `@ControllerAdvice`,
  `@RestControllerAdvice`), a CDI bean of a built-in scope
  (`@ApplicationScoped`, `@RequestScoped`, `@SessionScoped`,
  `@ConversationScoped`, `@Dependent`), a JSR-330 `@Singleton` or `@Named`
  class, a Micronaut `@Prototype`, `@Context` or `@Controller`, or an EJB
  `@Stateless`, `@Stateful`, `@Singleton` or `@MessageDriven`, so what it
  ran (a `SecureRandom` seeding a session key, say) read `unreachable` or
  only `no_callers`. Its constructors and its initializer code (field
  initializers and initializer blocks, the class's `<clinit>`) are now
  framework entries, and so is a constructor annotated `@Inject` (javax and
  jakarta) or `@Autowired`, with its class's initializer code. The entry
  catalog gains the Java shape `managed_type` (an annotation on a class a
  container instantiates) and the files `java/cdi.yaml` and
  `java/jakarta-inject.yaml`; a Java `decorator` entry now matches a
  constructor too. The calls of an instance initializer block (`{ ... }` in a
  class body) were missing from the graph and now belong to the class's
  `<clinit>`. The Java graph algorithm id is now `graph-algo-43`.
- A Go module whose go.mod quotes its path, such as gopkg.in/yaml.v3
  (`module "gopkg.in/yaml.v3"`), or puts a comment after it, now names its
  packages by the unquoted path. Before, its keys carried the quotes
  (`"gopkg.in/yaml.v3".(*Decoder).Decode`), so card targets and callers'
  imports, which spell `gopkg.in/yaml.v3.(*Decoder).Decode`, matched nothing
  in its graph. The module line is read with golang.org/x/mod's modfile, now
  a direct dependency and in the import guard's allowed modules. The Go graph
  algorithm id is now `graph-algo-go-18`.
- vulnreach: a card target naming a method that the class inherits now
  resolves to the nearest base that defines it, read from the fragment's
  supertypes. For example, requests' `Session.rebuild_proxies` resolves to
  `SessionRedirectMixin.rebuild_proxies`. Before, the target stayed unresolved
  and the card partial, so a dependency with no chain was `unknown` instead
  of `unreachable`.
- A Go program whose own directory sits below a `testdata` directory, such as
  a fixture of another repository or a checkout under `~/testdata`, keeps its
  `main` as an entry point. Only `testdata` directories inside the scanned
  project count as fixtures. Before, the check read the absolute path, so the
  module was judged a library and a chain that only uncalled code reaches came
  back as a `no_callers` root instead of dead code.
- A Python argument naming a class that only a `from m import *` binds now
  passes the module's public name for it. An example is
  `load(stream, SafeLoader)` in pyyaml's `yaml/__init__.py`, which passes
  `yaml.SafeLoader`. The name passes only when the module's exports resolve it
  to a class of the project; a builtin, a function, a lower-case variable or a
  name that no starred module defines passes nothing. In vulnreach, an
  `arg_value` condition on such a call is no longer `nonconstant`, so
  `yaml.safe_load` → `yaml.load` is `conditions_not_met` instead of
  `conditional`. The Python graph algorithm id is now `graph-algo-py-46`.

### Added

- AWS Lambda handlers are entry points:
  - A function that a `serverless.yml` (`functions.<name>.handler`) or an AWS SAM
    `template.yaml` (`Handler` under `CodeUri`, or from `Globals.Function`) names
    as a handler is a framework entry. This covers Node and Python, including
    dotted Python modules. The module body of that file is an entry too, since
    Lambda loads it before the first call.
  - Java: `handleRequest` of a `RequestHandler` or `RequestStreamHandler`.
  - Go: the function passed to aws-lambda-go's `lambda.Start` and its variants.
  - Python: routes and handlers that Powertools for AWS Lambda decorates
    (`@app.get`, `@logger.inject_lambda_context`, ...).
- The graph algorithm ids are now `graph-algo-42` (Java), `graph-algo-py-45`,
  `graph-algo-node-16` and `graph-algo-go-17`.

### Fixed

- A Node module whose top level only imports keeps the entry mark of its
  `<module>`, such as a package.json `main` or a Lambda handler file. Before,
  the mark was dropped because the module body was declared only later in the
  build.

### Changed

- `vulnreach`: `only_from_uncalled_code` uses `graphfrag.LiveFunctions`, the
  liveness the crypto export shares. A chain start counts as uncalled only
  when the producer judged it dead code (`dead_if_uncalled`) or only dead code
  calls it; an uncalled callback, decorated handler or dispatched method may
  run and keeps the chain's verdict. Fragments before graph-fragment-1.41 no
  longer get the reason.
- `no_callers_only` is set less often. A finding reached only from functions
  nothing calls keeps it only when those functions are dead code or sit in a
  module without an entry point (a library). A root the dead-code judgement
  keeps (a callback, a decorated function, a method a base type may dispatch
  to) may run, so it no longer marks the finding. This applies to the live
  export (`callgraph.CondensedTrace.NoCallersOnly`) and to the stitched one.
- Directories named `docs` or `doc` inside a JavaScript route tree (`app/`,
  `pages/` or `routes/` beside a `package.json`, or under its `src/`) are no
  longer skipped: they are pages, such as Next.js `app/docs/page.tsx`, not
  documentation. Documentation directories elsewhere are still skipped.
- The dead-code judgement keeps more functions live:
  - A string that is an import path ending in a function's name
    (`"app.context.branding"`, `"app.main:create_app"`) counts as a reference,
    as a framework setting or a server command names it.
  - Source files that declare no function (a Django settings module) are read
    for references too.
  - A JavaScript or TypeScript function declared as a value (an object literal
    method or property, `Card.Title = function CardTitle() {}`) is never dead.
  - A Go `main` under `testdata/` no longer makes its module a program: the go
    tool never builds it.

### Fixed

- A TypeScript or JavaScript import through a tsconfig.json or jsconfig.json
  alias (`@/components/x` under `paths`, or a specifier under `baseUrl`)
  links to the project file it names. Before, every call through an alias
  linked to nothing, which in a Next.js or Remix app cut most chains from a
  page or route to the code it uses. Comments, trailing commas and a relative
  `extends` in the config are read (graph-algo-node-15).
- A Python project nested below the scan root with a flat layout and a
  manifest that declares no packages (`backend/pyproject.toml` beside
  `backend/app/`) is re-rooted when its own files import its package by name
  (`from app import crud`). Before, its modules kept the `backend.` prefix and
  every cross-module call in it linked to nothing.

### Added

- Java entry points: Netflix DGS (`@DgsQuery`, `@DgsMutation`, `@DgsData`, ...)
  and Spring for GraphQL (`@QueryMapping`, `@SchemaMapping`, ...) data
  fetchers, and Android lifecycle callbacks (`onCreate`, `onReceive`,
  `onStartCommand`, ...) on activities, fragments, services, receivers,
  providers and the application (graph-algo-41).
- `graph-fragment-1.41`: a function carries `dead_if_uncalled` when the
  producing scan judged it dead code (uncalled, in a module with an entry
  point, droppable, never mentioned), and `scan_metadata.dead_if_uncalled`
  says the judgement was recorded. `Tracer.DeadIfUncalled` exposes it.
- Python `file_convention` entries: a module-level function a tool finds by
  its file's directory or name, in a file that imports the tool. First user:
  alembic `upgrade` and `downgrade` under `versions/`.
- `graphfrag.LiveFunctions` returns the functions of an application fragment
  a run may execute, over-approximated: entry points, uncalled functions not
  judged dead, methods not judged dead, and everything they call. It is the
  liveness vulnreach and the crypto export share.
- Python entry points:
  - Django management commands (`handle`, `add_arguments`), template tags and
    filters a `template.Library` registers, system checks, admin actions,
    `display` methods and list filters, form `clean` and `clean_<field>`, and
    `AppConfig.ready`.
  - aiohttp: `router.add_get("/x", h)` and its siblings, also on a router or
    app passed in as a parameter (`def setup_routes(app)`), `web.get("/x", h)`
    route definitions, `RouteTableDef` decorators and `web.View` methods.
  - graphene `resolve_<field>` and `mutate`, pydantic validators and
    serializers, SQLAlchemy `@event.listens_for` and `@validates`.
- Remix and React Router framework-mode entry points: a route module's
  `loader`, `action`, `meta`, default export and the other exports the router
  calls, under `app/routes`, in `app/root` and in `app/entry.server`, when
  package.json declares Remix or `@react-router/dev`.
- Entry-point catalog fields: `receiver: any` lets a registration call match
  by name alone when its receiver has no known origin (only for names no other
  framework uses), `hook: true` marks a callback (a validator, a template
  filter) that is an entry point but does not make its module a program, and
  a supertype's names may be patterns that keep a prefix (`resolve_*`).
- `vulnreach` (with `vulnreach/affected`): the vulnerability domain over `appreach`.
  Loads `scanoss-cards/3` cards with the `vuln` metadata key and the `affected`,
  `targets` and `conditions` rule keys, attaches their targets to the library
  fragments whose version is in range, evaluates `any`/`all`/`not`,
  `call_present` and `arg_value` conditions three-valued over the stitch, and
  `Analyze` serves `reachable`, `conditional`, `unreachable`, `unknown` or
  `not_analyzed` per dependency and advisory. A partial card or a name-level
  target match never ends as unreachable. See docs/VULNREACH.md.
- `cardmatch`: `Assets.Rules` returns the rules entries of v3 card files, with
  the metadata block and `Options.ExtraRuleKeys` values as plain values, for
  domains that keep data on their rules the matcher does not read.
- `cardmatch`: `Options.SkipBadCards` leaves out a card `Load` cannot read
  (unknown keys, a card kind or formula this matcher does not support, a rule
  the file does not define, a malformed value) instead of failing the whole
  load, and `Assets.Skipped` lists each one with its file, rule and reason. A
  card file that does not parse, or has another format, is left out whole.
  The default stays strict.
- `cryptoreach/schema`: `RulesInfo.SkippedCards` (`rules.skipped_cards`) counts
  the cards a scan left out because it could not read them. The interim report
  schema (and `cryptoreach.FindingsSchemaVersion`) is now `1.10`.
- Python entry points for agent tools: LangChain, MCP, OpenAI Agents and CrewAI
  tools now start call chains, so code a tool runs is reachable from that tool. (#72)
- `cryptoreach` (with `cryptoreach/conditioned`, `cryptoreach/pqc` and
  `cryptoreach/schema`): the crypto layer over `appreach` that the SCANOSS API
  and crypto-finder's offline client serve, moved from crypto-finder's
  `pkg/appreach`, `pkg/conditioned`, `pkg/pqc` and `pkg/schema` under MIT.
  The exported API is unchanged, so callers switch by import path. New
  dependencies: `github.com/Masterminds/semver/v3` and
  `github.com/scanoss/crypto-pqc-dataset`.
- `cardmatch`: hand cards for C, C++ and JavaScript/TypeScript rules. A `c:`,
  `cpp:` or `javascript:` card holds a rule formula that the language's
  compiler reads, like a Rust `rust:` card. Its entries replace the rule's
  site cards or compiled entries and run in the C matcher or the node
  matcher, and its metadata takes the metavariables and named groups the
  formula binds.
- `contracts`: an `attributes:` block types the objects a library class's
  attributes hold (`client.chat`), so a Python call through an attribute path
  such as `client.chat.send` can be typed.
- `cardmatch`: `Finding.Constants` names the bound variables whose value the
  matcher read from a constant rather than from the call's text, such as `MODEL`
  in `from_pretrained(MODEL_ID)`.
- `callgraph`: `EntryMark.HTTP` (and `FunctionDecl.EntryHTTP`) mark an HTTP
  route's handler, with or without a literal `Route`. A Python route on a Flask
  blueprint or FastAPI router built in the same file carries its prefix
  (`GET /users/<id>`), and a NestJS handler joins its controller's path
  (`GET /users/:id`).
- `callgraph`: `EntryMark.Framework` (and `FunctionDecl.EntryFramework`) name the
  framework of the catalog entry that marked an entry point, such as `flask`.
  It is not part of the graph fragment.
- `callgraph`: `EntryMark.Route` (and `FunctionDecl.EntryRoute`) carry the
  literal HTTP route of a Python or Node entry point, such as `POST /load`.
  It is not part of the graph fragment.
- `fragbuild`: builds the graph fragment of a call graph (`fragbuild.Build`),
  the input `cardmatch` reads.
- `cpreproc`: reads the regions of a C or C++ file that `#if 0` and other
  statically false conditionals disable.
- `appreach`: application reachability, moved from crypto-finder
  (`pkg/appreach`, the part that knows nothing of findings or responses) and
  relicensed MIT. `ParseDependencies` canonicalizes a pinned closure (purls,
  PEP 503 names, PEP 440 versions) into `Pins`; `NewClosure` names modules,
  splices components without a graph out of the dependency graph and builds
  the application's root fragment from its call sites; `Closure.Run`
  stitches with a fixed policy and returns the callgraph export and one
  `Verdict` per finding id (`reachable`, `unreachable`, or `unknown` with a
  reason such as `ambiguous_dispatch` or `dependency_without_graph`). Also
  `PurlToModule`, `ParsePurl`, `PyPIVersion`, `ComputeFindingID`,
  `FindingOwners`, `StitchIDs` and `DecodeProducerGraph`.
- `cardmatch`: the cards matcher, moved from crypto-finder
  (`internal/cardmatch`) and relicensed MIT. It matches card files or
  OpenGrep-style rules against a graph fragment's call sites.
  `cardmatch.Options` sets the rule metadata key (default `crypto`), extra
  v3 rules-entry keys, the card-file language function and the comparison
  policies. See [docs/CARDMATCH.md](docs/CARDMATCH.md).
- `parsememo`: the cross-process parse memo the matcher uses, enabled with
  `parsememo.Enable(dir)`.
- `github.com/dlclark/regexp2` is an allowed module (`internal/importguard`):
  cards and rules use Python `re` patterns (lookahead, named groups), which
  Go's RE2 rejects.
- CI step `Ruleset content guard` (`internal/rulesetguard`): fails on an
  unlisted rule-id-shaped token, on a YAML or card file outside `testdata/`
  whose rules carry a CycloneDX crypto block, and on a rule or card file
  under `testdata/` without the line `# rulesetguard: invented`.

- `graphfrag`: a C# external call carries `candidate_owners`
  (`graph-fragment-1.40`), the fully qualified types its owner can be: the
  caller's own namespace first, then one per `using` of the file. The stitch
  re-keys a C# call on them when nothing else resolves it and keeps the one
  owner a dependency declares, so an application's call into a NuGet
  dependency is no longer always unreachable. Two owners that resolve to
  different declarations take no edge. A fragment before 1.40 carries none and
  stitches as before.

### Changed

- `cardmatch`: a DSL hand card (`match:`, `constant:`, `declaration:`,
  `store:`) on a Rust, C, C++ or JavaScript/TypeScript rule is a load error.
  Those matchers do not run the DSL, so the card used to drop the rule's
  entries and match nothing.
- Node graphs move to `graph-algo-node-14`: a relative import naming no file at
  the root of the tree (`./crypto` with no `crypto.ts`) keeps its written form,
  so its calls are no longer read as the `crypto` package's. Stored
  `graph-algo-node-13` Node graphs must be mined again.
- Python graphs move to `graph-algo-py-41`: a call on a module-level object,
  such as `CLIENT.send()` in a function that does not bind `CLIENT` itself, is
  typed with the object's class, a call through attributes of a call's result
  on the same line (`Client().chat.send()`, `acme.make().send()`) is typed too,
  and fields and module objects bound to a call chain's result are typed once
  the chain is. Stored `graph-algo-py-40` Python graphs must be mined again.
- C# graphs move to `graph-algo-cs-3`: a receiver spelled with the name of a
  field, property or event the file declares is read as that value, not as a
  type a `using` could name, so it carries no owner alternatives. Stored
  `graph-algo-cs-2` C# graphs must be mined again.
- CI's `gofmt` step skips `testdata/`: source fixtures keep the layout their
  recorded fragments pin.

### Fixed

- `vulnreach`: an advisory reached only from application functions the entry points never call
  (dead code) is `unknown` with reason `only_from_uncalled_code` instead of `reachable`, when the
  application has recognized entry points; the chains are kept.

- `callgraph` (Python): an argument naming an imported class (`yaml.FullLoader`,
  `y.UnsafeLoader` after `import yaml as y`, `FullLoader` after `from yaml import
  FullLoader`) passes its qualified name as its value instead of no value, so
  `arg_value` conditions read it. All-caps constants and lower-case names still
  need a recorded value. Python graph algorithm `graph-algo-py-43`.
- `vulnreach`: a value missing from an `arg_value` `in` list is `not_met` only when
  it is provably none of them (a literal, an all-caps constant or a name of the
  target's own package); another package's class or a bare name may extend a
  listed one and is undetermined.

- Go: a method called directly on the result of a call
  (`jwt.NewParser().ParseUnverified(tok, claims)`, `x.F().M()`, longer chains)
  is typed from that call's result type, from the contracts, an in-corpus
  declaration or a read dependency package, as a call on a local bound from it
  already was. Before, the link stayed untyped and a stitched verdict through
  it ended `unknown` (`unresolved_dispatch`). A result type that is unknown
  (a generic result, an unread producer) or names an in-corpus type without
  that method keeps the link untyped. The Go graph algorithm id is now
  `graph-algo-go-16`.
- `appreach.StitchWithContext` fails at once with the context's error when the
  context is already done. Before, a stitch that finished first could win the
  race and the canceled run succeeded, which made `TestRunCancelled` flaky.
- `cardmatch`: `string: true` accepts a whole string literal only (adjacent
  literals included), and a constant's value only for a name, or a name read at
  a literal index, bound to it; `"a" if v else "b"` and a call holding a
  literal are no longer strings. A bound value keeps its quotes unless it is one
  whole literal (adjacent literals are joined), so `cfg.model ?? "x"` no longer
  loses its closing quote.
- `cardmatch`: a Python `**kw` or `*args` argument, and any positional argument
  after `*args`, no longer takes a position, so a card's position 0 no longer
  binds `**kw` in `f(model=m, **kw)`, and a position from the end binds
  nothing once `*args` hides the last arguments.
- `cardmatch` tests pass when run from the module cache. The Go fixtures
  under `cardmatch/testdata` held a `go.mod`, so the module zip left their
  directories out (`stat testdata/go_producer: no such file or directory`).
  They keep it as `go.mod.fixture` now, and `internal/moduleguard` fails on
  any `go.mod` below the module root.
- A dependency purl is no longer prefixed twice when the module the graph
  records is already a purl (NuGet, npm, Cargo and gem dependencies):
  `pkg:nuget/pkg:nuget%2FAcme.Crypto@2.4.0` is now `pkg:nuget/Acme.Crypto@2.4.0`,
  on chain frames and on the file-level dependency purl alike.

### Removed

- The ruleset guard no longer carries a list of hashed rule ids and messages
  (`internal/rulesetguard/denylist.txt`) or its generator
  (`internal/rulesetguard/gen`): a public hash list can be probed. The guard
  keeps the checks that need no knowledge of a private ruleset.
