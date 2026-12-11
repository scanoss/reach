// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path"
	"regexp"
	"strings"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

// Targets are annotations on a library's fragment. The stitcher reads an
// annotation as "a target in this function" whatever the domain, so a card's
// target functions go on the fragment as CryptoOperation values (the stored
// format's name, kept on the wire) and the stitch answers which of them the
// application reaches.

// CardsAffecting splits cards by whether the version of the package they name
// is inside their affected ranges. Unknown cards could not be decided (an
// unorderable version, a GIT-only range): callers analyze them and never let
// them end as unreachable.
func CardsAffecting(cards []*Card, eco affected.Ecosystem, version string) (in, unknown, out []*Card) {
	for _, c := range cards {
		switch c.Affected.Contains(eco, version) {
		case affected.InRange:
			in = append(in, c)
		case affected.Unknown:
			unknown = append(unknown, c)
		default:
			out = append(out, c)
		}
	}
	return in, unknown, out
}

// ResolvedTarget is a card target found in a fragment.
type ResolvedTarget struct {
	Card   *Card
	Target Target
	// Function is the fragment's key of the function the target resolved to.
	Function string
	// Lenient says the key matched without its arity or receiver parentheses
	// (a name-level match) instead of exactly. A lenient match may be an
	// overload other than the one the advisory means, so a card resolved
	// only leniently never proves a function unreachable.
	Lenient bool
	// FindingID is the id of the annotation the target became on the
	// fragment (the stitch derives the served finding id from it).
	FindingID string
}

// UnresolvedTarget is a card target the fragment has no function for.
type UnresolvedTarget struct {
	Card   *Card
	Target Target
}

// Annotated is a library fragment with its card targets attached.
type Annotated struct {
	Fragment Fragment
	Resolved []ResolvedTarget
	// Unresolved targets mark their card partial for this version: the flaw
	// may live in a function the graph does not hold.
	Unresolved []UnresolvedTarget
}

// Annotate returns frag with one annotation per function each card target
// resolves to; frag itself is not changed. The cards are the ones whose
// ranges hold the fragment's version (CardsAffecting).
func Annotate(frag Fragment, cards []*Card) Annotated {
	return AnnotatePaths(frag, cards, nil)
}

// AnnotatePaths is Annotate with an exact map from the fragment's file paths
// to the paths of the same files in the upstream repository (a SCANOSS file
// match's OssFilePath), for C and C++ targets. A file the map holds matches
// a target's file only when the mapped path equals it; any other file
// matches by path suffix. paths may be nil.
func AnnotatePaths(frag Fragment, cards []*Card, paths map[string]string) Annotated {
	out := Annotated{Fragment: frag}
	// The annotations are appended to a copy, so a fragment stored in a cache
	// keeps its own.
	out.Fragment.CryptoOperations = append([]CryptoOperation(nil), frag.CryptoOperations...)
	if out.Fragment.Module == "" {
		out.Fragment.Module = appreach.PurlToModule(frag.Component.Purl)
	}
	index := newFunctionIndex(frag)
	for _, card := range cards {
		for _, target := range card.Targets {
			var keys []string
			var lenient bool
			if target.File != "" {
				keys, lenient = index.resolveNative(target, paths)
			} else {
				keys, lenient = index.resolve(target.Function)
				if len(keys) == 0 {
					keys, lenient = index.resolveInherited(target.Function, frag.Supertypes)
				}
			}
			if len(keys) == 0 {
				out.Unresolved = append(out.Unresolved, UnresolvedTarget{Card: card, Target: target})
				continue
			}
			for _, key := range keys {
				fn := index.byKey[key]
				id := annotationID(card, key)
				out.Fragment.CryptoOperations = append(out.Fragment.CryptoOperations, CryptoOperation{
					Function:  key,
					FindingID: id,
					RuleID:    annotationRule(card, key),
					Symbol:    key,
					FilePath:  fn.FilePath,
					StartLine: fn.StartLine,
					EndLine:   fn.EndLine,
					Match:     target.Role,
				})
				out.Resolved = append(out.Resolved, ResolvedTarget{Card: card, Target: target, Function: key, Lenient: lenient, FindingID: id})
			}
		}
	}
	return out
}

// annotationRule is the rule id of an annotation. The stitch derives a
// finding's served id from the file, line and rule, so the rule carries the
// function: two targets of one card, or one function targeted by two cards,
// never share an id even when the fragment records no source positions.
func annotationRule(card *Card, function string) string {
	return card.RuleID + "@" + function
}

func annotationID(card *Card, function string) string {
	return appreach.ComputeFindingID(function, 0, card.RuleID)
}

// ServedFindingID is the id the stitch gives the annotation of op in the
// component key, as FindingVerdicts and the call graph export name it.
func ServedFindingID(module, version string, op CryptoOperation) string {
	return appreach.ComputeFindingID(appreach.DepPrefixedPath(op.FilePath, module, version), op.StartLine, op.RuleID)
}

type functionIndex struct {
	byKey      map[string]Function
	native     map[string][]string // C link name or C++ qualified name -> function keys, in fragment order
	nativeBase map[string][]string // the unqualified name of native -> its C link or C++ qualified names
	normalized map[string][]string // key without punctuation -> function keys, in fragment order
	canonical  map[string][]string // canonical name -> function keys, in fragment order
}

func newFunctionIndex(frag Fragment) *functionIndex {
	idx := &functionIndex{byKey: make(map[string]Function, len(frag.Functions)),
		normalized: make(map[string][]string), canonical: make(map[string][]string)}
	for _, fn := range frag.Functions {
		if fn.Signature == "" {
			continue
		}
		if _, dup := idx.byKey[fn.Signature]; dup {
			continue
		}
		idx.byKey[fn.Signature] = fn
		idx.normalized[normalizedKey(fn.Signature)] = append(idx.normalized[normalizedKey(fn.Signature)], fn.Signature)
		names := map[string]bool{canonicalName(fn.Signature): true}
		if fn.FunctionName != "" {
			names[canonicalName(fn.FunctionName)] = true
		}
		for name := range names {
			idx.canonical[name] = append(idx.canonical[name], fn.Signature)
		}
		if name, _ := gf.NativeLinkName(fn.Signature); name != "" {
			if idx.native == nil {
				idx.native = map[string][]string{}
			}
			if len(idx.native[name]) == 0 {
				if idx.nativeBase == nil {
					idx.nativeBase = map[string][]string{}
				}
				base := nativeBase(name)
				idx.nativeBase[base] = append(idx.nativeBase[base], name)
			}
			idx.native[name] = append(idx.native[name], fn.Signature)
		}
	}
	return idx
}

// resolve finds the functions a target key names: the function with that
// exact key, else the functions whose key differs only in punctuation (the same
// name), else every function with the same canonical name (lenient).
func (idx *functionIndex) resolve(key string) (keys []string, lenient bool) {
	if _, ok := idx.byKey[key]; ok {
		return []string{key}, false
	}
	if keys := idx.normalized[normalizedKey(key)]; len(keys) > 0 {
		return keys, false
	}
	return idx.canonical[canonicalName(key)], true
}

// resolveInherited finds the method a class inherits when the target names
// it on the class (requests' Session.rebuild_proxies, which
// SessionRedirectMixin defines): the method of the nearest base that has one,
// bases walked breadth first, as a Python MRO reads simple hierarchies. A
// method found exactly on a resolved base is an exact match; a base recorded
// as candidates joined by "|", or a method found only by canonical name, is
// lenient.
func (idx *functionIndex) resolveInherited(key string, supertypes map[string][]string) (keys []string, lenient bool) {
	owner, method, ok := splitMethodKey(key)
	if !ok || len(supertypes) == 0 {
		return nil, false
	}
	type base struct {
		name    string
		lenient bool
	}
	var order []base
	seen := map[string]bool{owner: true}
	queue := []base{{name: owner}}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		for _, recorded := range supertypes[cur.name] {
			candidates := strings.Split(recorded, "|")
			for _, name := range candidates {
				name = strings.TrimSpace(name)
				if name == "" || seen[name] {
					continue
				}
				seen[name] = true
				b := base{name: name, lenient: cur.lenient || len(candidates) > 1}
				order = append(order, b)
				queue = append(queue, b)
			}
		}
	}
	for _, b := range order {
		inherited := b.name + "." + method
		if _, ok := idx.byKey[inherited]; ok {
			return []string{inherited}, b.lenient
		}
		if found := idx.normalized[normalizedKey(inherited)]; len(found) > 0 {
			return found, b.lenient
		}
	}
	for _, b := range order {
		if found := idx.canonical[canonicalName(b.name+"."+method)]; len(found) > 0 {
			return found, true
		}
	}
	return nil, false
}

// splitMethodKey splits a method key into its class, as a supertypes map
// names it (no parentheses), and the method with its arity or overload
// suffix: "pkg.(C).m#2" is "pkg.C" and "m#2".
func splitMethodKey(key string) (owner, method string, ok bool) {
	key = strings.TrimSpace(key)
	head, suffix := key, ""
	if i := strings.Index(key, "#"); i >= 0 {
		head, suffix = key[:i], key[i:]
	}
	cut := strings.LastIndex(head, ".")
	if cut <= 0 || cut == len(head)-1 {
		return "", "", false
	}
	owner = strings.NewReplacer("(", "", ")", "", "*", "").Replace(head[:cut])
	return owner, head[cut+1:] + suffix, true
}

// normalizedKey drops the punctuation a generator and a graph spell
// differently for one function: the parentheses around a receiver and a Go
// pointer receiver's "*". "gopkg.in/yaml.v3.parser.peek" and
// "gopkg.in/yaml.v3.(*parser).peek" are one function. The arity stays: two keys
// that disagree on it may name different overloads, which only the lenient
// canonical name joins.
func normalizedKey(key string) string {
	return strings.NewReplacer("(", "", ")", "", "*", "").Replace(strings.TrimSpace(key))
}

var arityRe = regexp.MustCompile(`#\d+$`)

// canonicalName reduces a function key to package, receiver and method:
// "yaml.constructor.(FullConstructor).make#2" and
// "yaml.constructor.FullConstructor.make" are one name. Arity is dropped
// because a card written from a diff may not know the graph's overloads.
func canonicalName(key string) string {
	key = arityRe.ReplaceAllString(strings.TrimSpace(key), "")
	return strings.NewReplacer("(", "", ")", "").Replace(key)
}

// resolveLinkName finds the C or C++ functions whose link name (C) or
// qualified name (C++) is the symbol's, for a condition, which names a
// function without a file. Several are a lenient match: two copies, or
// overloads, of which the condition may mean one.
func (idx *functionIndex) resolveLinkName(symbol string) (keys []string, lenient bool) {
	name, _ := gf.NativeLinkName(symbol)
	if name == "" {
		return nil, false
	}
	keys = idx.native[name]
	return keys, len(keys) > 1
}

// resolveNative finds the functions a C or C++ target names: those whose
// link name (C) or qualified name (C++) is the target's, whose arity matches
// when the target gives one, and whose file is the target's file. A C graph
// keys a function by the directory its copy sits in (lz4.X for the
// repository, myapp/third_party/lz4/lib.X vendored) and a file-scoped static
// by its file, so the key cannot be written in a card; the name and the
// upstream file can. The match is lenient when the target gives no arity and
// the functions found differ in it (C++ overloads).
//
// The file is a hint, and so are a C++ name's qualifiers. When nothing
// matches both, the one function the copy defines under that name, in any
// file, resolves (sqlite's amalgamation sqlite3.c for a card's src/main.c, a
// function libpcap moved): it is the function the card names. Else the one
// function under a name whose qualifiers contain the target's or are
// contained in them (httplib::detail::stream_line_reader for a card's
// httplib::stream_line_reader) resolves leniently. A name defined in two
// places (a static of two files, a method of two classes) stays unresolved:
// nothing says which one is meant.
func (idx *functionIndex) resolveNative(target Target, paths map[string]string) (keys []string, lenient bool) {
	name, arity := gf.NativeLinkName(target.Function)
	if name == "" {
		return nil, false
	}
	keys, lenient = idx.nativeMatches([]string{name}, arity, target.File, paths)
	if len(keys) > 0 {
		return keys, lenient
	}
	if keys, lenient = idx.nativeMatches([]string{name}, arity, "", nil); idx.oneDefinition(keys) {
		return keys, lenient
	}
	var similar []string
	for _, other := range idx.nativeBase[nativeBase(name)] {
		if other != name && qualifiersCompatible(name, other) {
			similar = append(similar, other)
		}
	}
	if keys, _ = idx.nativeMatches(similar, arity, target.File, paths); idx.oneDefinition(keys) {
		return keys, true
	}
	if keys, _ = idx.nativeMatches(similar, arity, "", nil); idx.oneDefinition(keys) {
		return keys, true
	}
	return nil, false
}

// nativeMatches are the functions with one of names, of the arity when given,
// in file when given. Lenient: no arity given and the functions differ in it.
func (idx *functionIndex) nativeMatches(names []string, arity int, file string, paths map[string]string) (keys []string, lenient bool) {
	arities := map[int]bool{}
	for _, name := range names {
		for _, key := range idx.native[name] {
			fn := idx.byKey[key]
			fnArity := functionArity(fn)
			if arity >= 0 && fnArity != arity {
				continue
			}
			if file != "" && !sameFile(fn.FilePath, file, paths) {
				continue
			}
			keys = append(keys, key)
			arities[fnArity] = true
		}
	}
	return keys, arity < 0 && len(arities) > 1
}

// oneDefinition reports whether keys are one function: one name in one file
// (its overloads included).
func (idx *functionIndex) oneDefinition(keys []string) bool {
	if len(keys) == 0 {
		return false
	}
	first := idx.byKey[keys[0]]
	firstName, _ := gf.NativeLinkName(keys[0])
	for _, key := range keys[1:] {
		name, _ := gf.NativeLinkName(key)
		if name != firstName || idx.byKey[key].FilePath != first.FilePath {
			return false
		}
	}
	return true
}

// nativeBase is the last part of a C++ qualified name (a C name is its own).
func nativeBase(name string) string {
	if i := strings.LastIndex(name, "::"); i >= 0 {
		return name[i+2:]
	}
	return name
}

// qualifiersCompatible reports whether two C++ names of one base name have
// qualifiers one of which holds the other's in order: a::c and a::b::c are,
// a::c and d::c are not; a bare c is either (a card that omits the
// namespace), which oneDefinition then requires to be the only one.
func qualifiersCompatible(a, b string) bool {
	qa, qb := strings.Split(a, "::"), strings.Split(b, "::")
	qa, qb = qa[:len(qa)-1], qb[:len(qb)-1]
	if len(qa) == 0 && len(qb) == 0 {
		return false
	}
	if len(qa) > len(qb) {
		qa, qb = qb, qa
	}
	i := 0
	for _, q := range qb {
		if i < len(qa) && qa[i] == q {
			i++
		}
	}
	return i == len(qa)
}

// functionArity is the arity a function's key records, else the number of
// its parameters.
func functionArity(fn Function) int {
	if _, arity := gf.NativeLinkName(fn.Signature); arity >= 0 {
		return arity
	}
	return len(fn.ParameterTypes)
}

// sameFile reports whether a fragment file is the upstream file a target
// names: through paths exactly when it maps the file, else when one path
// ends with the other at a directory boundary (lib/lz4.c is
// third_party/lz4/lib/lz4.c in a vendored copy, and lz4.c in a graph built
// from lib/).
func sameFile(fragmentFile, upstreamFile string, paths map[string]string) bool {
	upstream := cleanPath(upstreamFile)
	if upstream == "" || fragmentFile == "" {
		return false
	}
	if mapped, ok := paths[fragmentFile]; ok {
		return cleanPath(mapped) == upstream
	}
	own := cleanPath(fragmentFile)
	return pathSuffix(own, upstream) || pathSuffix(upstream, own)
}

func cleanPath(p string) string {
	p = strings.TrimSpace(strings.ReplaceAll(p, "\\", "/"))
	if p == "" {
		return ""
	}
	return strings.TrimPrefix(path.Clean("/"+p), "/")
}

// pathSuffix reports whether long ends with short at a directory boundary.
func pathSuffix(long, short string) bool {
	return long == short || strings.HasSuffix(long, "/"+short)
}
