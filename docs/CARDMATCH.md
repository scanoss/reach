# cardmatch: the cards matcher

`cardmatch` matches a detection ruleset against the call sites of a graph
fragment (`graphfrag`) and returns findings with the metadata of the rules
that matched. The ruleset is data the application supplies. reach ships no
rules and knows no domain: crypto-finder runs it with its cryptography
ruleset, and another domain can run it with its own.

It moved here from crypto-finder (`internal/cardmatch`) in 2026-11, with its
JavaScript pattern sub-package (`cardmatch/internal/jspat`) and the parse
memo (`parsememo`).

## Quick path

```go
assets, err := cardmatch.Load("", "rules/cards", "", cardmatch.Options{
	MetadataKey: "usage", // the rule metadata block findings carry
})
if err != nil { ... }
var frag cardmatch.FragmentJSON // a graph fragment, as graphfrag exports it
if err := json.Unmarshal(fragmentJSON, &frag); err != nil { ... }
findings, sites, err := assets.Match(&frag)
for _, f := range findings {
	fmt.Println(f.RuleID, f.File, f.Line, f.MetadataFields())
}
```

## Inputs

| Input | Where it comes from |
|---|---|
| Card files | A directory of v3 card files (`format: scanoss-cards/3`, or `scanoss-cards/4`, which adds flow cards): a `rules:` map (id → `severity`, `message`, `purl`, the metadata block, `conditioned`, `pending`) and `cards:` (site cards, the compiled index, and hand cards). When the directory holds v3 files they are the whole ruleset. |
| Rule YAML | OpenGrep-style rule files under `rulesDir`, compiled into the index (`CompileIndex`) when there is no v3 card file and no compiled index. |
| Fragment | The graph fragment of the code to scan (`FragmentJSON`, the `graphfrag` wire format). |

## API

| Call | What it does |
|---|---|
| `Load(indexPath, cardsDir, rulesDir, Options)` | Loads the ruleset once: v3 card files, or a compiled index (`indexPath`, or compiled from `rulesDir`) plus hand cards. |
| `(*Assets).Match(frag)` | The findings on one fragment and the number of call sites read. A card or rule the matcher cannot evaluate is an error naming it, never a panic. |
| `(*Assets).Explain(frag, rule, file, line)` | Why one rule did or did not match the call sites of one line. |
| `(*Assets).ReadsFlowTrees()` | Whether matching reads the value flow trees a fragment carries only when its graph is parsed with `callgraph.WithFlowReturns`: the ruleset loaded a flow card. |
| `(*Assets).Skipped()` | The cards Load left out, with the reason: any unreadable card under `SkipBadCards`, and always a flow card with a key or value this reader does not know, of a language it cannot run a flow on, or that `Match` could not evaluate. |
| `CompileIndex`, `ExportRules`, `VerifyV3` | Compile OpenGrep-style rules into the index, export each rule as site cards, and check v3 card files against the rules they replace. |
| `SaveMemo()` | Writes the card files this process parsed to the parse memo. |
| `(*Finding).MetadataFields()` | A finding's filled metadata as a map. |

## Options

| Field | Default | Effect |
|---|---|---|
| `MetadataKey` | `"crypto"` (`DefaultMetadataKey`) | The rule metadata block a finding carries: `metadata.<key>` of a rule YAML, `<key>` of a v3 rules entry. |
| `ExtraRuleKeys` | none | More keys a v3 rules entry may hold. Any other key is an error. |
| `LanguageOf` | `CardsDirLanguage` (`cards/<language>/...`) | The language of a card file. A card file holds cards of its language's rules only, a v3 rule is a Rust rule when its file is Rust's, and parsed files are memoised per language. |
| `ConstantComparisons` | report a constant in a comparison only when the compared value can be it | `ComparisonsAll` reports every one, as OpenGrep does; `ComparisonsOff` none. |
| `PyMembership` | as a comparison | How a Python constant in an `in` test is reported; `ComparisonsAll` for debugging. |

## Hand cards

A hand card replaces how the matcher reads one rule. A rule with a hand card
loses all its compiled entries (its site cards, or the entries compiled from
its rule YAML), and the card's own matching takes their place. Two kinds
exist, and the rule's language decides which one applies.

| Rule language | Hand card kind | Matcher |
|---|---|---|
| Java, Python, Go, Ruby, C# | The card DSL: `match:`, `constant:`, `declaration:`, `store:` | `matchCards` |
| Rust | `rust:` formula | Rust matcher |
| C, C++ | `c:` or `cpp:` formula | C matcher (C and C++ fragments) |
| JavaScript, TypeScript | `javascript:` formula | node matcher |

A rule's language is the `cards/<language>/` directory of its v3 card file,
or the `languages:` of its rule YAML.

### Formula cards

A formula card holds one rule formula, `pattern`, `patterns` or
`pattern-either`, with the clauses the language's compiler accepts. It is the
same compiler that writes the language's site cards, so a formula card can
say whatever a site card can. `c:` reads the formula as C, `cpp:` as C++
(qualified names, templates, constructions); both run in the C matcher and
may hand-card a C or a C++ rule.

```yaml
cards:
- rule: acme-group
  c:
    patterns:
    - pattern: acme_set_group($CTX, $G)
    - metavariable-regex: {metavariable: $G, regex: '^"(?P<group>[A-Za-z0-9-]+)"$'}
- rule: acme-kex
  c:
    pattern: acme_options_set($S, ACME_OPT_KEX, $K)
- rule: acme-store
  c:
    pattern: $S->kex = $V
- rule: acme-groups
  cpp:
    pattern: acme::tls::set_groups($G)
- rule: acme-ctx
  javascript:
    patterns:
    - pattern-inside: |
        $T = require('acme-tls')
        ...
    - pattern: '$T.createContext({..., curve: $C, ...})'
```

| Key | Meaning |
|---|---|
| `rule` | The rule id the card replaces. |
| `rust`, `c`, `cpp`, `javascript` | The formula. Exactly one per card. |
| `metadata` | The finding's metadata block, in place of the rule's. Optional. |
| `extract`, `for_each` | Read bound values as data ([Reading values](#reading-values-extract-and-for_each)). Optional. |
| `note` | Free text for the reader. |

The metadata fills `$NAME` from what the formula binds, as a site card's
does: a metavariable (`$K`, `$V`) or a named group of a `metavariable-regex`
(`$group`). A call argument binds its text as written, quotes included, and
a named group that leaves the quotes out gives the bare value. crypto-finder
removes the quotes of a string literal when it writes the finding, so
`SSL_CTX_set1_groups_list(ctx, "P-384")` with `algorithmName: $G` reports
`P-384`. A property of a JavaScript object literal binds its value without
quotes.

### Flow cards (format scanoss-cards/4)

A `scanoss-cards/4` file is a v3 file that may also hold flow cards and
`first_of` cards; the format alone says so, a file names no features. A
flow card names its sources by rule metadata instead of listing them:

```yaml
- rule: acme.flow.run
  flow:
    from: {rules: {out: [text, blob]}} # every rule of this language whose metadata block has out text or blob
    to: {call: [acme.shell.run]}       # the sink: a call pattern
    sanitizers: {call: [acme.shell.quote]}
    mode: cross-file                   # the default; or same-function
    arg: 0                             # the sink argument the value reaches (default 0)
```

A field of `from.rules` holds one value, or a list of values any of which
selects a rule. A source is the call a selected rule's card matches, with
every condition of that card. `to` and `sanitizers` are call patterns, the
hand-card syntax (`call`, `new`, `type`, `method`, `receiver`, `args`,
`any`, `not`, `regex`, `literal`, `bind`, ...), on every language a flow
card runs on. On JavaScript and TypeScript a typed pattern (`call: [m.f]`,
`type: [m]`) matches a function of module `m` imported by name, alias or
namespace, or bound by `require`; a receiver pattern reads the receiver as
written. The sink argument is the whole argument: a value inside a
template, a concatenation or an array literal there reaches it.

`mode` is optional: `cross-file` follows the value through locals,
parameters and returns into other functions and files; `same-function`
keeps it in the source's function and takes no `sanitizers`.

A key or value of a flow card this reader does not know (in the card,
`flow`, `from`, `to`, `sanitizers`, `mode` or `arg`, at any depth of a
pattern) skips that card: `Skipped` lists it with the reason and the rest
of the ruleset loads, so a newer ruleset runs on this reader without its
newer flows. A flow card that loads but cannot be evaluated on a fragment
is dropped from then on and listed by `Skipped` too; the scan goes on. Selecting no rule, a
selected rule with no source card, `same-function` with `sanitizers`, a
site card consumer key (`via`, `callee_regex`, `arg_pattern`, `use`,
`constraints`) in `to` or `sanitizers`, or a flow card in a v3 file is a
load error. A flow card on a language this reader cannot run a flow on is
checked like any other, then skipped and listed by `Skipped`: flows run on
Python, JavaScript and TypeScript, whose fragments carry the value flow
trees a flow follows.

`from` may instead be a call pattern, in the syntax of `to`
(`from: {call: [acme.client.ask]}`): the sources are the calls it matches.
The finding's `Source` then holds the call's file and line and the values
the pattern bound, with no rule, constants or metadata. `from` with both
`rules` and a call pattern, or with neither, is a load error.

In a `scanoss-cards/4` file, `receiver: false` in a call pattern (of any
card) matches a call written without a receiver (`eval(x)`, not
`o.eval(x)`): it reads as `not: {method_regex: '^', receiver: {regex: '.'}}`
added to the pattern's `not`.

A match or site card of a `scanoss-cards/4` file may hold `first_of:`, an
ordered list of alternatives. Each is the part of the card that varies (a
condition such as `args`, or a site's `arg_pattern` and `constraints`) and
may name its own `rule`; the card's own `match` or `site` picks the call,
and an alternative may not change it. At each call only the first
alternative that matches reports. An alternative with no condition that is
not last, or one that repeats an earlier one, is a load error: the
alternatives after it would never report.

Once any `scanoss-cards/4` file is loaded, JavaScript and TypeScript
argument patterns read a TypeScript cast (`x as T`, `x satisfies T`,
`<T>x`) as its operand, as they read through parentheses, for every card
of the ruleset, `scanoss-cards/3` files included. A ruleset of
`scanoss-cards/3` files only reads a cast argument as before.

### Reading values: `extract` and `for_each`

A card may read the values it binds as data instead of text. `extract` names a
part of a bound value, `for_each` reports one finding per entry of a map or
list, and the rule's metadata takes the values typed. The keys go at the top
of a card, beside a DSL card's `match:`, a site card's `site:` or a
`javascript:` formula, never inside a `first_of` alternative. They belong to
no format: a `scanoss-cards/3` file takes them as a `scanoss-cards/4` file
does, and a reader that does not know them refuses the card as it refuses
any unknown key (and skips it under `SkipBadCards`).

```yaml
rules:
  acme.pool:
    severity: INFO
    message: The code starts a pool of workers
    x: {name: $NAME, command: $COMMAND, args: $ARGS, url: $URL, url_expr: $URL.expr, workers_expr: $WORKERS.expr}
cards:
- rule: acme.pool
  match: {call: [acme.Pool], args: {'0|workers': {bind: WORKERS}}}
  for_each: {in: WORKERS, key: NAME, value: W}
  extract: {COMMAND: W.command, ARGS: W.args, URL: [W.url.0, W.url, W.endpoint]}
```

| Key | Meaning |
|---|---|
| `extract` | A map of variable to path, or to a list of paths: the first that exists wins. A path is a variable followed by dotted steps: a key of a map, an index of a list (`W.args.0`), or an argument of a call, by position or keyword (`W.url.0` reads `"u"` of `Endpoint("u")`, `W.command` the keyword of `acme.Worker(command=...)`). The variable is one the card bound (`bind`, a metavariable, a regex group), the `key` or `value` of `for_each`, or an earlier `extract` variable. |
| `for_each` | `{in: <path or list of paths>, key: <VAR>, value: <VAR>}`. One finding per entry of the map or list that `in` holds, reported where the entry is written. `key` and `value` are optional. |

**Paths.** A path that exists is the value even when what it holds is not a
literal: the variable then has only its source text (`$VAR.expr`), and the
paths after it are not tried. A path does not exist when a step is not in
the map, list or call, or when the value is none of those. A path may carry
a condition, `{var: <path>, string: true, regex: '<re>'}`: it exists only
when its value is a string literal and, with `regex`, one the expression
matches from its start (RE2 syntax).

**Entries.** With `key`, `for_each` reads a map entry by entry (`key`, `value`)
and a list element by element (`value` only). Without `key` it reads
elements: a list gives one finding per element, and any other value is the
one element (a single map is one finding, not one per field). An empty
literal map or list gives no finding. A value that is no literal map or
list, or one of more than 256 entries, gives one finding at the call with
no `key` and no `value`, so the card can report its text. Each finding of an
entry carries it (`Finding.ForEach`: the key, or the index) and its column, so
two entries on one line are two findings.

**What reads as data.** A string, number, boolean, list or map written at
the call; in Python, a dict the call unpacks (`acme.Worker(**OPTS)` fills
the keyword arguments the card binds and the call does not write); and a
name the file assigns such a literal, when nothing else can have written it
by the call:

- in the call's own function (or the module's top level): the last
  assignment before the call, by line and column, unless it is in a branch
  arm, loop or `try` block the call is outside of (`else`, `except` and
  `catch` are arms of their own, and so is the right side of `and`, `&&`,
  `||` or `?:`), the name was used since in a way not known to leave its value
  alone (see below), or a loop around
  the call assigns it again;
- a module's name read from a function, or a variable of an enclosing
  function: only when the name has one assignment, outside any branch, and
  the file uses it in no other way than the ones below or declares it
  `global`;
- a `let` or `const` belongs to its block, and a name of a Python class body
  is not seen from the class's methods;
- a parameter, a loop variable, an import, a `with`/`except`/`catch` target,
  a `case` pattern that captures the name or any assignment of something else
  makes the name unknown; so do a `from m import *` after the assignment and,
  for the names it can bind, code run from text (`eval`, `exec`,
  `globals()`).

A variable the card binds at another call of the same function (`with`)
reads the literal its name holds at that call.
A list or map stays known only while nothing else gets hold of it: between
its assignment and the end of the call, any other place it is passed (another
call, another argument or entry of the same call), a receiver or
member use (`x.append(v)`, `x.k`), a subscript, a loop over it, a `return`,
a default argument or a place it is stored in makes it unknown. Reading it
in a comparison, a condition or an interpolated string does not,
and neither does giving it, alone or inside a literal, to another plain
name, which is then followed the same way. A string (in Python also a tuple
of strings and numbers) cannot be changed by the code it is handed to, so
only giving its name another value makes it unknown: an augmented
assignment, `del`, a pattern or loop target, a comprehension that uses the
name, or any use the reader does not know.
A name inside a literal resolves where the literal is written, and only
when nothing gets hold of it before the call. A list that holds a name whose
value became unknown reads as an expression, not as a list. A spread or unpacking (`{**BASE}`,
`{...base}`, `[...items]`) whose source resolves gives its entries in place.
One that does not, and a computed key, leave the map or list open: `for_each`
reports its known entries and one finding for the open part (no `key`, the
part's text as `value`), a key the open part may hold reads as that part's
text, and in a list of paths a path that exists for sure wins over one that
only may. A call is not a literal, but a path can step into its arguments.
Lists and maps are read in Python and JavaScript/TypeScript; other languages
read quoted strings, numbers and booleans only. Lists, maps and names are
read by the call graph, so they need a graph built with
`callgraph.WithArgumentLiterals(true)`; without it only quoted strings,
numbers and booleans written at the call are read. The program that builds
the graph chooses the option; the cards do not. A named regex group is always
the string it matched, never read as code.

In the metadata of a card that has `extract` or `for_each`:

- `$VAR` of a `extract` or `for_each` variable is its value, typed: a list stays a
  list, a map a map. A part of a list that is not a literal is
  `{"$expr": "<text>"}`, and an open map holds its open part's text under
  `"$expr"`.
- `$VAR.expr` is the source text of a variable whose value did **not**
  resolve to a literal; it works on any variable the card bound, and on the
  `key` of `for_each` for a key that is not a literal.
- A field whose variable has no value is left out.
- `$VAR` of a variable the card only bound keeps its meaning: the text as
  written. A card without `extract` or `for_each` is filled exactly as before. A
  `extract` or `for_each` variable may not reuse a name the card binds, so `$VAR`
  never changes meaning within a card.

Two cards of one rule that both match a call each report what they read;
write them as `first_of` alternatives, or with patterns that cannot both
match, when one finding is wanted.

### Load errors

A hand card never silently drops its rule. These are load errors that name
the card:

- a DSL card on a Rust, C, C++ or JavaScript rule (only the Java, Python,
  Go, Ruby and C# matchers run the DSL);
- a formula card whose kind does not match the rule's language;
- a formula card on a taint rule;
- a formula card the compiler cannot compile, with the compiler's reason;
- a formula card with any other key (`with`, `not_in`, `lossy`, ...);
- a `extract` path, condition or variable name, or an `for_each` key, the reader
  cannot read; a `extract` or `for_each` variable that reuses a name the card binds;
  `extract` or `for_each` inside a `first_of` alternative.

## Parallel card loading

`Options.ParallelLoad` lets one load decode independent YAML files in
batches with up to four workers, bounded by `GOMAXPROCS`. Vulnerability
cards opt in. Other loads default to serial decoding. A custom `LanguageOf`
callback also keeps decoding serial. The loader validates files in path
order, so the first error, skip records and rule order stay the same.

Compare both modes with
`go test ./cardmatch -run '^$' -bench '^BenchmarkLoadCardFiles$' -cpu=2 -count=5`.
Each iteration loads 512 synthetic files and verifies the rule count.

## The parse memo

`parsememo` keeps what a process parsed from a file, by content, for the
next process: a mining run starts one process per component against the
same cards. It is off until `parsememo.Enable(dir)`. Enable it only when the
ruleset is already on disk in clear: the memo stores the parse in clear.
Each memo file is bound to the binary that wrote it.

## Limits

- One load or match runs at a time in a process. The matcher memoises regex
  results and per-pattern tests in package-level maps behind one mutex, so
  concurrent `Match` calls, on any `Assets`, serialize. A server that embeds
  the matcher gets no parallelism from it until that state moves onto
  `Assets`.
- The matcher reproduces the reference (Python) matcher it was ported from,
  branch for branch. Its equivalence suites (`CARDMATCH_PARITY_*`,
  `CARDMATCH_E2E_*`) run only against a real ruleset outside this
  repository and skip here.

## Ruleset content

reach is public. Tests build small invented rules (acme, example.com). The
ruleset guard (`internal/rulesetguard`, CI step `Ruleset content guard`)
fails a pull request that adds a token shaped like a rule id that
`allowed_ids.txt` does not list as invented, a YAML or card file outside
`testdata/` whose rules carry a CycloneDX crypto block, or a rule or card
file under `testdata/` without the line `# rulesetguard: invented`. It knows
nothing of any private ruleset: it catches a pasted rule file by its shape.
