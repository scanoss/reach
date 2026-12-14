# Vulnerability reachability (`vulnreach`)

`vulnreach` answers, for each advisory that affects a dependency of an
application (direct or transitive): does the application reach the vulnerable
code, and do the conditions the advisory needs hold? It is a domain of reach
(see [NEW_DOMAIN.md](NEW_DOMAIN.md)), built like `cryptoreach` over
[`appreach`](ARCHITECTURE.md): one stitch of the application's call sites over
the pinned closure's graph fragments, with the advisory's functions annotated
as targets.

```
cards (.cards)  ──LoadDir──▶  []Card
                                │  CardsAffecting(version)   affected ranges
                                ▼
library fragments ──Annotate──▶ targets as annotations   (+ probes for conditions)
                                │
application call sites ─────────┴──▶ appreach.Closure.Run ──▶ verdicts, chains, caller values
                                                │
                              Condition.Evaluate (met | not_met | undetermined)
                                                ▼
                              Analyze ──▶ Report: one verdict per (dependency, advisory)
```

## Card schema

A card file is a `scanoss-cards/3` file ([CARDMATCH.md](CARDMATCH.md)) loaded
with `Options{MetadataKey: "vuln", ExtraRuleKeys: ["affected", "versions",
"targets", "conditions"], ParallelLoad: true}` (`vulnreach.CardmatchOptions`).
One rule is one advisory of one
package. Files live at `cards/<language>/<ecosystem>/<package>/<ADVISORY>.cards`.

```yaml
format: scanoss-cards/3
rules:
  vuln.GHSA-8q59-q68h-6hv4:           # vuln.<advisory id>, optionally #qualifier
    severity: HIGH
    message: "PyYAML < 5.4: arbitrary object construction via unsafe Loader"
    purl: pkg:pypi/pyyaml             # no version
    affected: [{introduced: "0", fixed: "5.4"}]
    targets:
      - {function: "yaml.constructor.(FullConstructor).make_python_instance", role: root_cause}
      - {function: "yaml.load", role: trigger}
    conditions:
      any:
        - {call_present: "yaml.full_load"}
        - {arg_value: {target: "yaml.load", index: 1, keyword: Loader,
                       in: [FullLoader, Loader, UnsafeLoader], if_absent: met}}
    vuln:
      id: GHSA-8q59-q68h-6hv4
      aliases: [CVE-2020-14343]
      generator: "1.0.0"
      model: "qwen/qwen4-35b-a3b"
      advisory_modified: "2026-01-15T00:00:00Z"
      validated_against: "pkg:pypi/pyyaml@5.3.1"
      partial: false
cards: []
```

`ParseCard` validates a rule and returns a `*CardError` that names the file,
the rule and the field path (`conditions.all[1].not.call_present: want a
symbol`). `LoadDir` loads what is valid and lists the rest in
`CardSet.Invalid`; an invalid card is not analyzed, so a dependency whose only
card is invalid reads as having none.

### Keys

| Key | Required | Meaning |
|---|---|---|
| rule id | yes | `vuln.<advisory id>`. An advisory that names several packages is one rule per package: `vuln.GHSA-x#pkg-b`. The text before `#` must equal `vuln.id`. |
| `purl` | yes | The package, without a version (`@` is an error). |
| `severity`, `message` | no | Carried to the report. |
| `affected` | yes | A list of intervals, see below. |
| `versions` | no | For `pkg:github` (C and C++): every version the affected list was classified against, see [GitHub components](#github-components-c-and-c). |
| `targets` | yes, unless `vuln.partial: true` | Functions that carry the flaw, by graph function key, with a `role`. |
| `conditions` | no | The condition tree. Absent: the flaw is exploitable whenever a target runs. |
| `vuln.id` | yes | Advisory id. |
| `vuln.aliases` | no | Other ids (CVE, GHSA, PYSEC). |
| `vuln.generator`, `model`, `advisory_modified`, `fix_commits`, `confidence` | no | Provenance. |
| `vuln.validated_against` | no | `purl@version` of the graph the targets were resolved against when the card was made. |
| `vuln.partial` | no | Some targets the generator found did not resolve; the card may miss part of the flaw. |
| `vuln.unvalidated` | no | No graph was available to check the targets. |
| `vuln.git_ranges` | no | Provenance: the advisory's OSV GIT ranges the affected versions were classified from, `[{repo, introduced, fixed, last_affected, limit}]`, `repo` required. |

Keys inside `vuln:` that this package does not know are ignored (provenance
may grow); unknown keys in `affected`, `targets` and `conditions` are errors.

### `affected`

Each item is one of:

| Form | Meaning |
|---|---|
| `{introduced, fixed}`, `{introduced, last_affected}`, `{introduced, limit}` | One interval. `introduced: "0"` is the beginning of time. `type` is `ECOSYSTEM` unless given (`SEMVER`, `ECOSYSTEM`, `GIT`). |
| `{type: SEMVER, events: [{introduced: "2.0.0"}, {fixed: "2.1.0"}]}` | An OSV range as is, with events in any order. |
| `{versions: ["3.0", "3.1"]}` | Enumerated versions; a union with the ranges. |

Versions must be quoted strings (`5.4` unquoted is a YAML float).

The evaluator (`vulnreach/affected`) is three-valued: affected, not affected,
unknown. Ordering by ecosystem: Go, npm and crates.io use semver (a leading
`v` and Go pseudo-versions such as `v0.0.0-20230101000000-abcdef123456` are
semver prereleases, `+incompatible` is ignored); PyPI uses PEP 440 (epochs,
pre, post and dev releases, local segments); Maven uses a port of
`ComparableVersion`. Type `SEMVER` ranges are always compared as semver. A
`GIT` range, a version that does not parse, an event that does not parse, or
an ecosystem without an ordering is unknown, never "not affected".

#### GitHub components (C and C++)

A C or C++ component is a repository, `pkg:github/<owner>/<repo>`, and its
versions are the SCANOSS spellings of tags and short commit hashes, which
have no ordering. Such a card lists each affected version as a point
interval and names, in the rule-level `versions`, every version it
classified:

```yaml
    purl: pkg:github/lz4/lz4
    affected:
      - {introduced: "1.9.2", last_affected: "1.9.2"}
      - {introduced: "1.9.3", last_affected: "1.9.3"}
    versions: ["1.8.2", "1.9.2", "1.9.3", "1.9.4"]
    targets:
      - {function: LZ4_decompress_generic, file: lib/lz4.c, role: root_cause}
    vuln:
      id: CVE-2021-3520
      git_ranges: [{repo: github.com/lz4/lz4, introduced: "641b453", fixed: "5ff8396"}]
```

A version is affected when a point interval or a `{versions: [...]}` item
names it, not affected when `versions` holds it and nothing names it, and
unknown otherwise: a version newer than the card was never classified. Any
interval that is not a point (`fixed`, `limit`, `GIT`) cannot be read
without an ordering, so with one present an unnamed version is unknown.
Files live at `cards/c/github/<owner>/<repo>/` and `cards/cpp/github/...`.

### `targets`

`function` is a function key of the stitched graph (`pkg.(Type).method#arity`
in Java-like fragments; Python module functions are `module.function` with no
arity: use the keys of the graph the card is validated against). `role`:

- `root_cause`: the function that holds the flaw.
- `trigger`: a function callers use to reach it (the public API).

A C or C++ target also has `file`: the path of the defining file from the
root of the upstream repository (`lib/lz4.c`). A graph key depends on where
the component's copy sits (`lz4.X` in the repository, `myapp/third_party/lz4/lib.X`
vendored), so such a target names the function instead: its C link name, or
its C++ qualified name (`(ns::Class).method` or `ns::Class::method`, with an
optional `#arity`). Two targets may share a function name in different
files (two `static` functions).

A target with `file` resolves by name, not by key. A fragment function
matches when the name its key ends with is the target's: for C, the part
after the last dot (`lz4/lib.X`, or `lz4/lib/lz4.c.X` for a static); for C++,
the parenthesised scope joined to the method (`lib.(zz::Decoder).decode` is
`zz::Decoder::decode`). With `#arity` only that overload matches; without
it every overload does, and the match is lenient when they differ. The
function's file must be the target's: through `Input.UpstreamPaths` exactly
when the caller maps the file (a SCANOSS match's `OssFilePath`), else when one
path ends with the other at a directory boundary (`third_party/lz4/lib/lz4.c`
and `lz4.c` both match `lib/lz4.c`; `hc.c` does not match `lz4hc.c`). So a
file-scoped static resolves only through its own file.

#### Linking C and C++ calls

A C graph keys a call it could not resolve in the caller's directory by the
caller's directory: the application's call to `LZ4_decompress_safe` is
`myapp/src.LZ4_decompress_safe`, and a C++ call to `zz::free_decode` is
`app.(zz).free_decode`. No key of the library is spelled so. `Analyze` links
these calls by symbol name, as a linker does (`StitchOptions.NativeLink`,
`graphfrag/stitch_native_link.go`): an external call of a C or C++ fragment
that no key of the closure defines joins every definition of its link name in
the closure's C and C++ fragments, the application's own included (a call into
another directory of the same tree). The link name is the C callee as written
(a call through a pointer or a member links nothing) or the C++ qualified
name; of several C++ overloads, those of the call's arity stay. A file-scoped
static never links. Every component copy is linked as if statically, so a
link does not need a dependency edge.

- One definition: an exact edge.
- Several definitions (two copies of zlib both define `inflate`, or the
  application and a component define the same global): an edge to each, not
  traversed. A real link picks one by link order, which a source scan cannot
  know, so a target reached only through such a call is `unknown` with
  `ambiguous_symbol`.
- A call to a name nothing defines that is a function-like macro is expanded
  one level: the identifiers the macro's body calls are linked as above.
  `Input.NativeMacros` holds the macros, by name, with the identifiers each
  body calls; `cpreproc.FunctionMacrosInDir` reads them from a source tree
  (the application's and the components'). Deeper expansion and token pasting
  are not read.

C++ links by more than a name, as the compiler decides before the linker
(`graphfrag/stitch_native_cpp.go`):

- A name is looked up where the call is written: an unqualified call through
  the file's using declarations and directives (`using zz::parse;`,
  `using namespace zz;`), a qualified one also inside an inline namespace
  (`zz::fast` defined as `zz::v2::fast`), a method also in the nearest base
  class defining it. A smart pointer's `->` calls the class it points to, and
  template arguments are dropped from the scope. A class written unqualified
  (`Codec* c` under `using zz::Codec;` or `using namespace zz;`, or inside
  `namespace zz { ... }`) is read in the caller's enclosing namespaces and
  through its file's usings; one written as a type alias (`using Src =
  zz::Codec;`, `typedef zz::Codec Src;`) is typed as the aliased class by the
  builder from graph-algo-cpp-8.
- A method called on a class the closure knows by no name (a template
  parameter, a type the graph could not resolve; std's classes excepted) may
  run any closure method of its name: each joins as an ambiguous candidate,
  so a target reached only through them is `unknown` (`ambiguous_symbol`),
  never unreachable.
- Overloads: a call joins the definitions whose parameter count is its
  argument count, read off the call site. The builder keeps an overload under
  the name of the first declaration read and links that one to it; the stitch
  replaces that link by one from each call of the name passing as many
  arguments as the overload takes, so `decode(1)` no longer reaches
  `decode(int, int)`.
- Virtual calls: a call on a class also reaches the method's override in
  every class of the closure derived from it (class hierarchy analysis over
  the C++ fragments' `supertypes`), as an `interface_dispatch` edge whose
  declared type is the base. A call through a `zz::Stream&` reaches
  `zz::FileStream::read`, not the `read` of an unrelated class.
- Constructing an object (`zz::Buffer b(4);`, `new T`, `T{}`, a member
  initializer) reaches the destructor of its class and of each base, from
  the function that constructs it: RAII runs the destructor when the object
  goes out of scope. This over-approximates a heap object never deleted.

The link is stitch-time, but for the C++ class bases it reads, which a C++
graph records as its `supertypes` from graph-algo-cpp-7 (an older graph links
without cross-fragment dispatch). A chain still starts at the application
function that makes a call into a dependency (application functions that
call only within their own directory are not in the application's fragment).

The generator (scanoss/vuln_rules) also writes its validation record on each
target. These keys are optional and informational, except `resolved`:

| Key | Meaning |
|---|---|
| `as_generated` | The symbol the model wrote, before it was rewritten to a graph key. |
| `resolution` | How the key was found: `exact`, `normalized`, `lenient`, `overloads`, `relocated`. |
| `resolved` | `false` when the generator could not place the target in the graph it validated against. Such a card is partial: it can be reachable or conditional, never unreachable. |
| `reason` | Why a target is unresolved: `package_not_in_graph`, `symbol_not_found`, `ambiguous`, `resolved_in_other_package`. |
| `candidates` | The keys an ambiguous symbol matched. |

Each resolved target is attached to the library fragment as an annotation
(`CryptoOperation`, the stored format's name) whose rule id is
`<card rule>@<function>`, so served finding ids never collide.

Resolution: an exact key match first. Failing that, a normalized match: the
same key without the parentheses around the receiver and a Go pointer
receiver's `*`, with the same arity (`gopkg.in/yaml.v3.parser.peek` resolves
`gopkg.in/yaml.v3.(*parser).peek`). It names the same function, so it is not
lenient. Failing that, a lenient match: the same key ignoring `#arity` as well
(`yaml.(load)#2` resolves `yaml.load`), which may name every overload. A
lenient match is recorded (`TargetStatus.Lenient`). Failing all three, a
method the class inherits: the class's bases (the fragment's `supertypes`)
are walked breadth first and the nearest one defining the method resolves it
(`requests.sessions.Session.rebuild_proxies` resolves
`requests.sessions.(SessionRedirectMixin).rebuild_proxies`). A match on a
resolved base is exact. A base recorded as `|`-joined candidates, or a
method found only by its canonical name, is lenient. A target with no match is
unresolved, which makes the card partial for that version.

A card the generator marked partial because some targets carry
`resolved: false` (it validated them on another version's graph, often a
thinner one) is not partial for a version where every target resolves: that
version's graph is the evidence. A card marked partial for any other reason
(by hand, or with no unresolved target) stays partial.

### `conditions`

A tree. A node has exactly one of:

| Node | Value |
|---|---|
| `any: [..]` | met if one child is met; not met if all are; else undetermined |
| `all: [..]` | not met if one child is not met; met if all are; else undetermined |
| `not: {..}` | negation; undetermined stays undetermined |
| `call_present: <symbol>` | a call to the symbol anywhere in the entry-rooted application and closure graph |
| `arg_value: {...}` | the value callers pass an argument of a function |

`call_present`: the functions the symbol names (exact key, else lenient) are
annotated as probes; met when the entry-rooted application reaches one, not
met when it reaches none and the search was complete, undetermined when a
probe's reach is unknown (ambiguous dispatch, capped search, a dependency
without a graph in the way). A symbol no fragment of the closure declares
(a standard-library function) is met by a direct call from the application,
else undetermined.

`arg_value`:

| Field | Meaning |
|---|---|
| `target` | Function key of the called function (resolved like a target). |
| `index`, `keyword` | The argument: its 0-based position and/or the name it is passed under. At least one. Give both when the parameter can be passed either way: with the keyword alone a positional call cannot be matched and reads as absent. |
| `property` | npm only: a single boolean option in a direct object literal. Requires `index` and forbids `keyword`. |
| `in` | Values that make the condition met; any other value the analysis can tell apart from them is not met (see below). |
| `not_in` | Values that make it not met; with no `in`, any other value is met. |
| `if_absent` | `met`, `not_met` or `undetermined` (default) when a reachable call does not pass the argument. |
| `nonconstant` | The same, for a reachable call whose value is not a constant the analysis can read (default `undetermined`). |

For example, `arg_value: {target: acme/index.draw, index: 1, property: strict, in: [true]}`
checks the second argument of each direct call to that exact npm function.
`draw(data, {strict: true})` is met; `draw(data, {"strict": false})` is not met
if the search is complete and no other call could match. One certain match
suffices even if other calls are ambiguous or the search is incomplete.
Only `true` and `false` are valid comparison values and a value cannot
appear in both `in` and `not_in`. `if_absent` and
`nonconstant` must be omitted or `undetermined`. A `keyword` alone never
selects a property.

The reader accepts flat object literals up to 4096 bytes with simple ASCII
identifier keys (optionally quoted) and literal booleans. Other fields may
also contain null, unsigned decimal integers or simple unescaped strings.
Missing keys, spreads, duplicates, computed keys, variables and unsupported
syntax are undetermined. Condition evidence reports only the boolean, not
the object. No defaults or caller-propagated values are inferred.

For ordinary arguments, values are compared as the call graph wrote them:
quotes are ignored, and a qualified name matches its last segment (`yaml.FullLoader` matches
`FullLoader`). A Python argument that names an imported class passes its
qualified name, whatever alias the file used (`FullLoader` after `from yaml
import FullLoader`, `y.UnsafeLoader` after `import yaml as y`). A class that
only a `from m import *` binds passes the binding module's public name
(`SafeLoader` in pyyaml's `yaml/__init__.py` passes `yaml.SafeLoader`) when the
module's exports resolve it to a class of the project. A parameter or local of
the same name keeps its own value. A value missing from `in` is not
met only when it is provably none of the listed values: a literal, an
all-caps constant (`Cipher.ENCRYPT_MODE`), or a name of the target's own
package (`yaml.SafeLoader` for `yaml.load`). A bare name or another
package's class (`app.loaders.MyLoader`) may extend a listed one and is
undetermined. Values come from the stitch (`RunConfig.SelectorCalls`,
`Result.SelectorValues`): a constant at a call site, or a parameter a wrapper
forwards, traced up through its callers. Each reachable way the argument is
filled gives one outcome (a value, absent, not a constant, ambiguous), and
they are combined as a disjunction: the flaw is there if any reachable call
passes a vulnerable value. `not_met` needs an outcome for every reachable
call and a complete search (no value cap, no call-chain cap).

## Verdicts

`Analyze(ctx, Input)` returns one `AdvisoryVerdict` per (dependency
purl@version, advisory) with a card whose ranges include or cannot exclude the
version, plus `NotAnalyzed` entries for advisories the caller names
(`Input.KnownAdvisories`) that no card covers.

| Verdict | Meaning | VEX mapping |
|---|---|---|
| `reachable` | A chain from an entry point reaches a target and the conditions are met, or there are none. | `affected` |
| `conditional` | A chain reaches a target but a condition is undetermined, or decided not met (reason `conditions_not_met`). | `under_investigation` |
| `unreachable` | No chain reaches any target, every target resolved exactly, and nothing was suppressed or ambiguous; or no code of the closure calls into the dependency at all (reason `dependency_not_entered`). | `not_affected` |
| `unknown` | Ambiguous dispatch, a capped search, a dependency without a graph, an undecidable range, a weakened card with no chain, or chains only from dead code (reason `only_from_uncalled_code`). | `under_investigation` |
| `not_analyzed` | The advisory is known to affect the dependency and no card covers it (reason `no_card`), or its card says the fix has no function-level sink, such as a dependency bump (reason `no_sink`, from `vuln.no_sink`). | no statement |

Advisories whose card ranges exclude the pinned version are no finding at
all: they are listed in `Report.NotAffectedVersion`, apart from the verdicts.

Each verdict carries its `reason`, the status of each target (resolved
functions, lenient or not, reachability), the shortest call chains (at most
`Input.MaxChains`, default 5), and, when a chain exists and the card has
conditions, the outcome of the tree and of every leaf.

### Framework code the framework calls

Some flaws sit in code that no call of the closure reaches, because the
framework calls it itself: the embedded server Spring Boot starts, the
request filter an auto-configuration registers, the handler aiohttp installs
for a static route. The entry-point catalog lists such code in a file's
`dependency_entries` (callgraph/entrypoints): the dependency functions, the
calls of which the application must reach one (`when_called`, as
`SpringApplication.run`), and the components the closure must hold
(`when_present`, as the servlet container). When both hold, the stitch roots
those functions as `framework_entry` (`graphfrag.StitchOptions.ActivatedEntries`);
an entry activated so may activate another rule. They are tried only for a
target no application entry reaches, so a chain from the application's own
code is kept when there is one.

The cost is false reachables where the framework has the code on its path
but the application turns it off in configuration (a disabled metrics filter,
a custom server factory): the rule reads the classpath, not the
configuration. A rule never activates from the classpath alone, and adds
nothing to an application that does not start the framework.

### Chain evidence

A chain's `root_kind` says what its first frame is (`main`,
`framework_entry`, `no_callers`). A chain that starts in a dependency starts
at an activated framework entry (see above). A frame carries its component, function
key, file and line, the resolution of the call into it when it is not exact
(`resolution`, `entry_declared_type`), and the call that leaves it, into the
next frame, read caller side as the crypto chains are. In Python, a `main`
chain starts at the file's `<module>` or, for the body of an
`if __name__ == "__main__":` block, at its `<main>`: that block is the
script's entry, and no chain enters it from a module that imports the file.
Reading a property (`@property`, `functools.cached_property`, `@reify`) is a
call to its getter, so a chain can pass through one. Each frame has these
fields:


| Field | Meaning |
|---|---|
| `call_site_line` | The call's line in the frame's file. Absent on the last frame. |
| `parameters` | The call's arguments (graphfrag `ExportParameter`: index, keyword, expression, constant value, data-flow sources). |
| `argument_expression`, `resolved_value` | The first argument with an expression, and its constant value when there is one. |
| `conditions` | The card conditions judged on this call: `condition` (index into the verdict's `conditions`), `kind`, `subject`, the `argument_expression`, the `value` passed, its `source` (`constant`, `caller`, `absent`, `nonconstant`, `spread`) and the `outcome` it gives. |
| `excerpt`, `excerpt_unavailable` | The source around `call_site_line` (around `line` on the last frame), or why there is none (`no_source`, `unreadable`, `out_of_range`). |

An `arg_value` result lists in `sites` every reachable call it read (caller,
file, line, called function, value, source, outcome); a frame's `conditions`
are the sites that are its own outgoing call. `Analyze` never reads source:
the excerpts come from `AttachExcerpts(verdicts, dir)`, where `dir` names the
local directory of a component's source ("" when it is not here), and only
files under those directories are read (graphfrag `SourceExcerpts`, the
bounds of `ExcerptContextLines` and `ExcerptLineMaxRunes`).

### Fail-closed rules

`unreachable` is a claim of absence; it is returned only when the evidence is
exhaustive. Without a chain, each of these makes the verdict `unknown` instead:

| Cause | Reason |
|---|---|
| The card is partial (`vuln.partial`), including a partial card with no targets, unless every `resolved: false` target resolves in this version's graph | `partial_card` |
| A target does not resolve in this version's graph | `unresolved_targets` |
| No target resolved at all | `no_target_resolved` |
| A target resolved only leniently (name-level) | `lenient_target_resolution` |
| The affected range could not be decided (GIT range, unparseable version) | `affected_range_unknown` |
| The dependency has no graph | `dependency_without_graph` |
| No call proved, and at least one path to the target dependency crosses a missing graph (even if another path is complete) | `dependency_without_graph` |
| Only through an interface call with several implementations | `ambiguous_dispatch` |
| Only through a C or C++ call whose symbol several components define | `ambiguous_symbol` |
| Only through a call linked by name | `unresolved_dispatch` |
| The route search hit a cap | `search_capped` |

### Dependencies nothing enters

The first five weaknesses above are about the card and the graph of the
dependency: a flaw may sit in code the graph does not hold. None of that code
runs when nothing calls into the dependency. With
`RunConfig.EnteredComponents`, the stitch walks forward from every
application function, used or not, over every edge it builds (typed,
ambiguous dispatch, name-linked, classpath), and also counts a dependency as
entered when any call in the closure names one of its functions, even a call
it refuses to traverse. A dependency outside that set is not entered: its
cards are `unreachable` with reason `dependency_not_entered`, partial or not.
The rule is off when the application's call sites are missing or any
component of the closure has no graph, since such a component could call
anything. Code loaded by name at run time (a Python module named only in a
settings string, `importlib`, a Node `require` of a computed path, Java
reflection) is not seen, the same blind spot that a plain `unreachable` has.

### Code nothing calls

The stitch roots every application function that calls into a dependency,
so a function nothing calls (dead code) proves a chain too. Liveness is
`graphfrag.LiveFunctions`, the same the crypto export uses: entry points
(`main`, a framework entry), every uncalled function the producer did not
judge dead code, every method not judged dead (a base type may dispatch to
it), module and class initializers, and everything they call. The producer
judges a function dead (`dead_if_uncalled`, graph-fragment-1.41) only when
nothing calls or names it, it sits in a module with an entry point, and it is
a shape no framework calls by itself (a free function, a static method), so a
callback, a decorated handler or a function a setting names stays live. When
every chain into the advisory starts at a function outside that live set, the
verdict is `unknown` with reason `only_from_uncalled_code` instead of
`reachable` or `conditional`; the chains stay for triage. It is not
`unreachable`: reflection or a call the graph does not see may still run that
code. A fragment without entry kinds or without the dead-code judgement, an
application with no recognized entry point (a library), a capped chain
search, or conditions decided not met keep the usual verdict.

With a chain, a condition decided not met never ends `unreachable`: it is
`conditional` with reason `conditions_not_met`, or
`conditions_not_met_partial_card` on a card with one of the first five
weaknesses. A wrongly resolved argument or a card whose conditions are too
narrow must not clear an advisory; only "no target is reached" does. A lenient or partial card can still
prove a chain: `reachable` and `conditional` are not weakened by it.

## Using it

```go
set, err := vulnreach.LoadDir(cardsDir)           // set.Invalid lists unusable cards
report, err := vulnreach.Analyze(ctx, vulnreach.Input{
	Dependencies: deps,       // []appreach.Dependency, pinned closure
	Fragments:    fragments,  // keyed as appreach.Pins.Keys names them; absent = no graph
	CallSites:    callSites,  // the application's graph-fragment document
	Cards:        set,
})
```

The stitch runs once per call, whatever the number of advisories. Fragments
are not modified: annotations go on copies.

## Application endpoint contract

`vulnreach/application.go` is the wire contract of
`POST /v3/vulnerabilities/reachability/application`, shared by the server and
its clients. The server loads the stored graphs of `Plan.Keys` and the cards it
serves and calls `Plan.Run`, which is `Analyze` grouped per dependency; it does
no I/O itself.

```go
plan, rejected := vulnreach.NewPlan(req, limits) // rejected is a Response to answer with
edges, ok := plan.RequestEdges()                 // else plan.EdgesFrom(recorded)
resp, err := plan.Run(ctx, fragments, edges, cards)
resp.VulnRulesVersion = rulesVersion
```

Request:

| Field | Meaning |
| --- | --- |
| `schema_version` | `"1"` |
| `dependencies` | the pinned closure, as `appreach.Dependency` (`purl`, `version`, `direct`, `requires`, ...) |
| `call_sites` | the application's graph-fragment document (supported schema only) |
| `include_call_chains` | keep `call_chains` on the verdicts (default false) |
| `max_chains_per_advisory` | 0 is 5; at most 128 |
| `known_advisories` | optional, purl to advisory ids or aliases the client knows affect it; one without a card is `not_analyzed/no_card`. A purl not in `dependencies` rejects the request |

Response: `schema_version`, `vuln_rules_version` (set by the caller),
`dependencies`, `summary` (count per verdict), `info_code`, `info_message`,
`status` (`{status: "SUCCESS", message}`).

Each dependency has `purl`, `version`, `direct`, `info_code`, `info_message`,
`advisories` (`AdvisoryVerdict`, as in Verdicts above) and
`not_affected_version`.

Info codes: `READY`, `NO_INFO`, `INVALID_REQUEST`, `UNSUPPORTED_SCHEMA`. A
rejected request answers 200 with `INVALID_REQUEST` or `UNSUPPORTED_SCHEMA`
and no dependencies. On a dependency, `READY` means it had a graph; `NO_INFO`
means the server has none for it and the client must answer that dependency
locally (a card on it comes out `unknown/dependency_without_graph`). On the
envelope, `NO_INFO` means no dependency had a graph.

## Open questions

Choices made fail-closed that the owner may want to revisit.

1. **Chain with conditions decided not met.** Decided (owner, 2026-12-11):
   served as `conditional` with reason `conditions_not_met`, never
   `unreachable`. Measured on the live cards, narrow conditions were the
   largest cause of false `unreachable` verdicts.
2. **Undecidable ranges are analyzed, not skipped.** A GIT-only range or an
   unparseable version is analyzed like an in-range card and can never end
   `unreachable`. The alternative, `not_analyzed`, hides advisories whose OSV
   record only has commit ranges.
3. **`if_absent`, `nonconstant` default to undetermined.** The card's
   author must say what a missing or unreadable argument means; a default the
   callee applies is not visible to the graph.
4. **`arg_value` with `keyword` only** cannot see positional calls; they read
   as absent. Cards that can be called both ways must give `index` too. The
   generator should fill both from the target's signature.
5. **Lenient matching is by name, not signature.** Overloads with the same
   name all become targets. A card written from a diff may name an overload
   that is not the vulnerable one; the verdict can then only be `reachable`
   (over-reporting), never `unreachable`.
6. **One rule id per advisory and package.** Rule ids are unique across a
   ruleset (cardmatch enforces it), so an advisory in several packages needs a
   `#qualifier`.
7. **`call_present` on a symbol outside the closure** is undetermined unless
   the application calls it directly; the closure holds no graph to say who
   else does.
8. **Wire names.** Annotations are `CryptoOperation` / `crypto_annotations`
   (R5 of the plan); a generic alias is not part of this change.
9. **Cards are not matched against call sites.** The hand cards a file may
   hold (`cards:`) are validated by cardmatch and available as
   `CardSet.Matcher`, but conditions are evaluated over the stitch, not by
   running those cards.
