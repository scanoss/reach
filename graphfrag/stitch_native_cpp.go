// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import (
	"path"
	"strings"
)

// stitch_native_cpp.go is the C++ part of the native link pass
// (stitch_native_link.go): what a C++ linker, and the compiler before it,
// decide by more than a symbol's name.
//
//   - A name is looked up as the compiler would where the call is written:
//     an unqualified call through the file's using declarations and
//     directives, a qualified one also inside an inline namespace
//     (zz::fast defined as zz::v2::fast), a method also in the class's bases.
//     A class or namespace the closure does not know by the name written
//     (`Stream` under `using zz::Stream;`, or inside `namespace zz`) is read
//     in the caller's enclosing namespaces and through its file's usings.
//   - A method called on a class the closure does not know by any of those
//     names (a template parameter, a type the graph could not resolve) may
//     run any closure method of its name: those join as ambiguous candidates,
//     so a finding reached only through them is unknown, never unreachable.
//   - Overloads: the builder keeps an overload under the name of the first
//     declaration read and links that one to it. A call joins the overload
//     whose parameter count is its argument count, and that link is split by
//     the arity of each call of the name.
//   - A call on a class also reaches the method's override in every class
//     of the closure derived from it (class hierarchy analysis over the
//     fragments' supertypes): a call through a base pointer runs the
//     override of the object's class, which another fragment may define.
//   - Constructing an object reaches its class's destructor and its bases'
//     (RAII: the destructor runs when the object goes out of scope), an
//     edge from the function that constructs it.

// cppHierarchyLimit bounds the walks over the class hierarchy; it only
// guards against a malformed or cyclic one.
const cppHierarchyLimit = 32

// cppLinkFacts holds what a C++ link reads besides definitions by name.
type cppLinkFacts struct {
	// files maps each C++ function of the closure to its file.
	files map[graphNode]string
	// usings are each fragment's file-scope using declarations and
	// directives by file (Fragment.CPPUsings).
	usings map[ComponentKey]map[string][]string
	// bases and children are the closure's direct class hierarchy.
	bases    map[string][]string
	children map[string][]string
	// overloads maps a declaration holding a name to the overloads the
	// builder kept beside it under a file key.
	overloads map[graphNode][]graphNode
	// byMember maps the last part of each qualified link name to the names:
	// the inline namespace lookup's candidates. Built on first use.
	byMember map[string][]string
	// scopes are the classes and namespaces the closure knows: each
	// definition's scope and the scopes enclosing it, and every class of the
	// hierarchy. Built on first use.
	scopes map[string]bool
}

func newCPPLinkFacts() *cppLinkFacts {
	return &cppLinkFacts{
		files:     map[graphNode]string{},
		usings:    map[ComponentKey]map[string][]string{},
		bases:     map[string][]string{},
		children:  map[string][]string{},
		overloads: map[graphNode][]graphNode{},
	}
}

func (f *cppLinkFacts) addFunction(node graphNode, file string) {
	f.files[node] = file
}

func (f *cppLinkFacts) addOverload(plain, overload graphNode) {
	f.overloads[plain] = append(f.overloads[plain], overload)
}

func (f *cppLinkFacts) addFragment(key ComponentKey, fragment Fragment) {
	if len(fragment.CPPUsings) > 0 {
		f.usings[key] = fragment.CPPUsings
	}
	for class, bases := range fragment.Supertypes {
		class = cppScopeName(class)
		for _, base := range bases {
			base = cppScopeName(base)
			if base == "" || base == class || containsString(f.bases[class], base) {
				continue
			}
			f.bases[class] = append(f.bases[class], base)
			f.children[base] = append(f.children[base], class)
		}
	}
}

// cppUsings reads a C++ fragment's file-scope using declarations
// ("zz::parse") and directives ("zz::") from its imports.
func cppUsings(imports map[string][]GraphFragmentImport) map[string][]string {
	var out map[string][]string
	for file, list := range imports {
		for _, imp := range list {
			text := strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(imp.Text), ";"))
			rest, ok := strings.CutPrefix(text, "using ")
			if !ok || strings.Contains(rest, "=") {
				continue // an #include, or an alias declaration
			}
			rest = strings.TrimSpace(rest)
			entry := ""
			if ns, directive := strings.CutPrefix(rest, "namespace "); directive {
				entry = strings.TrimPrefix(strings.TrimSpace(ns), "::") + "::"
			} else if strings.Contains(rest, "::") {
				entry = strings.TrimPrefix(strings.TrimPrefix(rest, "typename "), "::")
			}
			if entry == "" || entry == "::" {
				continue
			}
			if out == nil {
				out = map[string][]string{}
			}
			out[file] = append(out[file], entry)
		}
	}
	return out
}

// cppLinkName is a C++ qualified name as the link pass compares it: the
// class a smart pointer's `->` reaches, and template arguments, dropped from
// its scope (zz::Vec<int>::push links as zz::Vec::push).
func cppLinkName(name string) string {
	scope, member := splitCPPName(name)
	if scope == "" {
		return member
	}
	return cppScopeName(scope) + "::" + member
}

// cppScopeName is a class or namespace name without template arguments or a
// leading "::", read through a std smart pointer.
func cppScopeName(scope string) string {
	scope = strings.TrimPrefix(strings.TrimSpace(scope), "::")
	for _, ptr := range []string{"std::unique_ptr<", "std::shared_ptr<"} {
		if inner, ok := strings.CutPrefix(scope, ptr); ok && strings.HasSuffix(inner, ">") {
			inner = inner[:len(inner)-1]
			if comma := topLevelComma(inner); comma >= 0 {
				inner = inner[:comma] // a deleter argument
			}
			scope = strings.TrimPrefix(strings.TrimSpace(inner), "::")
			break
		}
	}
	return stripTemplateArgs(scope)
}

func topLevelComma(s string) int {
	depth := 0
	for i, r := range s {
		switch r {
		case '<':
			depth++
		case '>':
			depth--
		case ',':
			if depth == 0 {
				return i
			}
		}
	}
	return -1
}

func stripTemplateArgs(s string) string {
	if !strings.Contains(s, "<") {
		return s
	}
	var b strings.Builder
	depth := 0
	for _, r := range s {
		switch {
		case r == '<':
			depth++
		case r == '>':
			if depth > 0 {
				depth--
			}
		case depth == 0:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// splitCPPName splits a qualified name at its last "::" outside template
// arguments: zz::Codec::decode is zz::Codec and decode.
func splitCPPName(name string) (scope, member string) {
	if i := strings.LastIndex(name, "::operator"); i >= 0 {
		return name[:i], name[i+2:]
	}
	depth := 0
	for i := len(name) - 1; i > 0; i-- {
		switch name[i] {
		case '>':
			depth++
		case '<':
			depth--
		case ':':
			if depth == 0 && name[i-1] == ':' {
				return name[:i-1], name[i+1:]
			}
		}
	}
	return "", name
}

// lastPart is the last "::" part of a name.
func lastPart(name string) string {
	_, member := splitCPPName(name)
	return member
}

// fragmentSignatures is the set of a fragment's function keys.
func fragmentSignatures(fragment Fragment) map[string]bool {
	out := make(map[string]bool, len(fragment.Functions))
	for i := range fragment.Functions {
		out[fragment.Functions[i].Signature] = true
	}
	return out
}

// overloadedDeclaration is the key of the declaration a file-keyed C++
// function was kept beside (callgraph's rekeyRedefinition): the same key
// under its directory instead of its file, when the fragment holds it.
func overloadedDeclaration(fn *Function, prefix string, signatures map[string]bool) (string, bool) {
	base := path.Base(strings.ReplaceAll(fn.FilePath, "\\", "/"))
	suffix := strings.TrimPrefix(fn.Signature, prefix)
	if suffix == fn.Signature || !strings.HasPrefix(suffix, ".") {
		return "", false
	}
	dir := strings.TrimSuffix(strings.TrimSuffix(prefix, base), "/")
	plain := dir + suffix
	if dir == "" {
		plain = suffix[1:]
	}
	return plain, signatures[plain]
}

// cppLinkTargets are the groups a C++ call links: the definitions of the
// name it names where it is written; the overrides of it in the classes
// derived from its class; and, for a construction, the destructors.
func (idx *nativeLinkIndex) cppLinkTargets(name string, arity int, caller graphNode) []nativeLinkGroup {
	scope, member := splitCPPName(name)
	if scope != "" && len(idx.byName[name]) == 0 {
		if q := idx.qualifyScope(scope, caller); q != scope {
			scope, name = q, q+"::"+member
		}
	}
	var groups []nativeLinkGroup
	resolved := idx.cppResolve(name, caller)
	for _, n := range resolved {
		groups = append(groups, nativeLinkGroup{defs: idx.definitions(n, arity)})
	}
	if len(resolved) == 0 {
		groups = append(groups, idx.macroTargets(name)...)
	}
	switch {
	case scope == "" || strings.HasPrefix(member, "~"):
	case lastPart(scope) == member:
		groups = append(groups, idx.destructorGroups(scope)...)
	default:
		groups = append(groups, idx.overrideGroups(scope, member, arity, resolved)...)
	}
	if len(groups) == 0 && idx.unknownClass(scope, member) {
		groups = idx.anyMethodGroups(member, arity)
	}
	return groups
}

// knownScope reports a class or namespace the closure knows by name.
func (idx *nativeLinkIndex) knownScope(scope string) bool {
	if idx.cpp.scopes == nil {
		idx.cpp.scopes = map[string]bool{}
		for n := range idx.byName {
			for s, _ := splitCPPName(n); s != ""; s, _ = splitCPPName(s) {
				idx.cpp.scopes[s] = true
			}
		}
		for class, bases := range idx.cpp.bases {
			idx.cpp.scopes[class] = true
			for _, b := range bases {
				idx.cpp.scopes[b] = true
			}
		}
	}
	return idx.cpp.scopes[scope]
}

// qualifyScope names the class or namespace a scope written in the caller
// stands for: the scope itself when the closure knows it; else, inside each
// namespace or class enclosing the caller, innermost first; else through
// the caller's file's using directives and declarations. A scope none of
// them names a known one stays as written.
func (idx *nativeLinkIndex) qualifyScope(scope string, caller graphNode) string {
	if idx.knownScope(scope) {
		return scope
	}
	var candidates []string
	callerName, _, _ := splitNativeKey(caller.Function)
	for s, _ := splitCPPName(cppLinkName(callerName)); s != ""; s, _ = splitCPPName(s) {
		candidates = append(candidates, s+"::"+scope)
	}
	first, rest, nested := strings.Cut(scope, "::")
	if file, ok := idx.cpp.files[caller]; ok {
		for _, entry := range idx.cpp.usings[caller.Component][file] {
			switch {
			case strings.HasSuffix(entry, "::"):
				candidates = append(candidates, entry+scope)
			case lastPart(entry) == first && nested:
				candidates = append(candidates, entry+"::"+rest)
			case lastPart(entry) == first:
				candidates = append(candidates, entry)
			}
		}
	}
	for _, c := range candidates {
		if c = cppLinkName(c); idx.knownScope(c) {
			return c
		}
	}
	return scope
}

// unknownClass reports a method call on a class the closure does not know
// by any name it could stand for; std's classes are known not to be the
// closure's.
func (idx *nativeLinkIndex) unknownClass(scope, member string) bool {
	if scope == "" || strings.HasPrefix(member, "~") || lastPart(scope) == member || idx.knownScope(scope) {
		return false
	}
	return scope != "std" && !strings.HasPrefix(scope, "std::")
}

// anyMethodGroups are the closure's methods named member, of any class, as
// one group of unresolved candidates.
func (idx *nativeLinkIndex) anyMethodGroups(member string, arity int) []nativeLinkGroup {
	idx.inlineNamespaced(member) // builds byMember
	var defs []graphNode
	for _, n := range idx.cpp.byMember[member] {
		defs = append(defs, idx.definitions(n, arity)...)
	}
	if len(defs) == 0 {
		return nil
	}
	return []nativeLinkGroup{{defs: defs, unresolved: true}}
}

// cppResolve lists the names with definitions a C++ call's name stands for:
// itself; else, unqualified, the names the caller's file's using
// declarations and directives give it; else, qualified, the name inside an
// inline namespace; else the method in the nearest base class defining it.
func (idx *nativeLinkIndex) cppResolve(name string, caller graphNode) []string {
	if len(idx.byName[name]) > 0 {
		return []string{name}
	}
	scope, member := splitCPPName(name)
	if scope == "" {
		return idx.throughUsings(name, caller)
	}
	if names := idx.inlineNamespaced(name); len(names) > 0 {
		return names
	}
	seen := map[string]bool{scope: true}
	level := idx.cpp.bases[scope]
	for depth := 0; depth < cppHierarchyLimit && len(level) > 0; depth++ {
		var next []string
		for _, base := range level {
			if seen[base] {
				continue
			}
			seen[base] = true
			if n := base + "::" + member; len(idx.byName[n]) > 0 {
				return []string{n}
			}
			next = append(next, idx.cpp.bases[base]...)
		}
		level = next
	}
	return nil
}

// throughUsings are the qualified names an unqualified call reads as
// through its file's using declarations and directives.
func (idx *nativeLinkIndex) throughUsings(name string, caller graphNode) []string {
	file, ok := idx.cpp.files[caller]
	if !ok {
		return nil
	}
	var out []string
	for _, entry := range idx.cpp.usings[caller.Component][file] {
		n := ""
		switch {
		case strings.HasSuffix(entry, "::"):
			n = cppLinkName(entry + name)
		case lastPart(entry) == name:
			n = cppLinkName(entry)
		}
		if n != "" && len(idx.byName[n]) > 0 && !containsString(out, n) {
			out = append(out, n)
		}
	}
	return out
}

// inlineNamespaced are the defined names that are name with namespaces
// inserted after its first part, as an inline namespace inserts one
// (zz::fast defined as zz::v2::fast). Only names the closure defines and the
// call's own spelling does not are candidates, so it over-approximates only
// a call that would otherwise link nothing.
func (idx *nativeLinkIndex) inlineNamespaced(name string) []string {
	if idx.cpp.byMember == nil {
		idx.cpp.byMember = map[string][]string{}
		for n := range idx.byName {
			if scope, member := splitCPPName(n); scope != "" {
				idx.cpp.byMember[member] = append(idx.cpp.byMember[member], n)
			}
		}
	}
	want := strings.Split(name, "::")
	var out []string
	for _, candidate := range idx.cpp.byMember[want[len(want)-1]] {
		parts := strings.Split(candidate, "::")
		if len(parts) > len(want) && parts[0] == want[0] && isSubsequence(want, parts) {
			out = append(out, candidate)
		}
	}
	return out
}

// isSubsequence reports want's parts appearing in parts in order.
func isSubsequence(want, parts []string) bool {
	i := 0
	for _, p := range parts {
		if i < len(want) && p == want[i] {
			i++
		}
	}
	return i == len(want)
}

// overrideGroups are the definitions of member in every class of the
// closure derived from class, transitively, but those already linked.
func (idx *nativeLinkIndex) overrideGroups(class, member string, arity int, linked []string) []nativeLinkGroup {
	var groups []nativeLinkGroup
	seen := map[string]bool{class: true}
	level := idx.cpp.children[class]
	for depth := 0; depth < cppHierarchyLimit && len(level) > 0; depth++ {
		var next []string
		for _, derived := range level {
			if seen[derived] {
				continue
			}
			seen[derived] = true
			if n := derived + "::" + member; !containsString(linked, n) {
				if defs := idx.definitions(n, arity); len(defs) > 0 {
					groups = append(groups, nativeLinkGroup{defs: defs, dispatch: class})
				}
			}
			next = append(next, idx.cpp.children[derived]...)
		}
		level = next
	}
	return groups
}

// destructorGroups are the destructors that run for an object of class: its
// own and its bases', each a group.
func (idx *nativeLinkIndex) destructorGroups(class string) []nativeLinkGroup {
	var groups []nativeLinkGroup
	seen := map[string]bool{}
	level := []string{class}
	for depth := 0; depth < cppHierarchyLimit && len(level) > 0; depth++ {
		var next []string
		for _, c := range level {
			if seen[c] {
				continue
			}
			seen[c] = true
			if defs := idx.byName[c+"::~"+lastPart(c)]; len(defs) > 0 {
				groups = append(groups, nativeLinkGroup{defs: defs})
			}
			next = append(next, idx.cpp.bases[c]...)
		}
		level = next
	}
	return groups
}

// splitOverloads gives each call of a name the overload its argument count
// selects. The builder links the declaration holding a name to every
// overload kept beside it, so a call of one reached all; an overload of
// another parameter count is now reached from the calls passing that many
// arguments (or an unknown number) instead.
func (idx *nativeLinkIndex) splitOverloads(adjacency map[graphNode][]adjacencyEdge) {
	split := map[graphNode][]graphNode{}
	for plain, overloads := range idx.cpp.overloads {
		for _, o := range overloads {
			if idx.arityOf[o] != idx.arityOf[plain] {
				split[plain] = append(split[plain], o)
			}
		}
	}
	if len(split) == 0 {
		return
	}
	for plain, overloads := range split {
		kept := adjacency[plain][:0]
		for _, e := range adjacency[plain] {
			if e.entryCall == nil && containsNode(overloads, e.target) {
				continue // the builder's link to the overload
			}
			kept = append(kept, e)
		}
		adjacency[plain] = kept
	}
	for caller, edges := range adjacency {
		var added []adjacencyEdge
		for _, e := range edges {
			overloads := split[e.target]
			if len(overloads) == 0 {
				continue
			}
			arity := callArity(0, e.entryCall)
			if arity == idx.arityOf[e.target] {
				continue
			}
			for _, o := range overloads {
				if arity < 0 || arity == idx.arityOf[o] {
					moved := e
					moved.target = o
					added = append(added, moved)
				}
			}
		}
		adjacency[caller] = append(adjacency[caller], added...)
	}
}

func containsNode(nodes []graphNode, n graphNode) bool {
	for _, v := range nodes {
		if v == n {
			return true
		}
	}
	return false
}

// addDestructorEdges gives each call of a C++ constructor the graph joined
// an edge to the destructors of its class and bases.
func (idx *nativeLinkIndex) addDestructorEdges(adjacency map[graphNode][]adjacencyEdge) {
	added := map[graphNode][]adjacencyEdge{}
	for caller, edges := range adjacency {
		for _, e := range edges {
			if _, cpp := idx.cpp.files[e.target]; !cpp {
				continue
			}
			name, _, _ := splitNativeKey(e.target.Function)
			scope, member := splitCPPName(cppLinkName(name))
			if scope == "" || lastPart(scope) != member {
				continue
			}
			for _, group := range idx.destructorGroups(scope) {
				for _, d := range group.defs {
					if d != caller {
						dtor := e
						dtor.target = d
						added[caller] = append(added[caller], dtor)
					}
				}
			}
		}
	}
	for caller, edges := range added {
		adjacency[caller] = append(adjacency[caller], edges...)
	}
}
