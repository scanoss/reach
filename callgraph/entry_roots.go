// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"path/filepath"
	"strings"
)

// RootKind says what the first frame of a call chain is: why the walk back
// from the crypto stopped there.
type RootKind string

const (
	// RootKindMain is a program entry point: a Java `static main(String[])`,
	// or a free function named main in the other ecosystems.
	RootKindMain RootKind = "main"
	// RootKindFrameworkEntry is a method a framework calls rather than the
	// application: a Java method that overrides a method of a type outside
	// the application (HttpHandler.handle, Runnable.run, HttpServlet.doPost),
	// or one carrying a request-mapping, scheduling or listener annotation.
	RootKindFrameworkEntry RootKind = "framework_entry"
	// RootKindNoCallers is an application function that no application code
	// calls and that is not recognized as an entry point. On a scan without
	// user code (a library scanned alone) it is a graph root: the library's
	// public surface. In a module with an entry point most such functions are
	// dead code, not roots (entry_scope.go).
	RootKindNoCallers RootKind = "no_callers"
	// RootKindDepthLimit is an application frame where the walk stopped
	// because of the depth limit, with callers it did not follow. The chain is
	// real but may not start at an entry point.
	RootKindDepthLimit RootKind = "depth_limit"
)

// rootKindRank orders root kinds for chain selection: a chain from a
// recognized entry point tells a reader more than one from a function nothing
// calls, which tells more than one the depth limit cut.
func rootKindRank(kind RootKind) int {
	switch kind {
	case RootKindMain, RootKindFrameworkEntry:
		return 0
	case RootKindNoCallers:
		return 1
	case RootKindDepthLimit:
		return 2
	default:
		return 3
	}
}

// entryMark reports whether decl is a recognized entry point, its kind, and
// the catalog entry that recognized it. isUserType tells whether a fully
// qualified type belongs to the application.
func (t *Tracer) entryMark(decl *FunctionDecl, isUserType func(string) bool) (EntryMark, bool) {
	if decl == nil || IsSyntheticDispatchHub(decl.ID) || isTestDeclaration(decl) {
		return EntryMark{}, false
	}
	if decl.EntryKind != "" {
		return EntryMark{Kind: decl.EntryKind, Rule: decl.EntryRule, Route: decl.EntryRoute, Framework: decl.EntryFramework, HTTP: decl.EntryHTTP}, true
	}
	if isMainFunction(decl) {
		return EntryMark{Kind: RootKindMain}, true
	}
	if mark, ok := nativeEntryMark(decl); ok {
		return mark, true
	}
	if isCSharpDeclaration(decl) {
		return t.csharpSupertypeEntryMark(decl, isUserType)
	}
	return t.javaCallbackEntryMark(decl, isUserType)
}

func isMainFunction(decl *FunctionDecl) bool {
	if BaseFunctionName(decl.ID.Name) != "main" {
		return false
	}
	if decl.notProgram || strings.EqualFold(filepath.Base(decl.FilePath), "lib.rs") {
		return false
	}
	if decl.ID.Type == "" {
		return true
	}
	if strings.HasSuffix(decl.FilePath, ".java") {
		// static void main(String[] args), and since Java 25 (JEP 512) an
		// instance main and one without parameters.
		return !decl.Abstract && (len(decl.Parameters) == 0 || (len(decl.Parameters) == 1 && strings.HasPrefix(decl.Parameters[0].Type, "String")))
	}
	return decl.Static && len(decl.Parameters) == 1
}

// javaCallbackEntryMark recognizes a Java method that code outside the
// application calls: an @Override of a method of an external type
// (HttpHandler.handle, Runnable.run), or a container callback the catalog
// names on a subtype of a container type, which is often written without
// @Override (HttpServlet.doPost).
func (t *Tracer) javaCallbackEntryMark(decl *FunctionDecl, isUserType func(string) bool) (EntryMark, bool) {
	if decl.Static || decl.ID.Type == "" {
		return EntryMark{}, false
	}
	owner := decl.ID.Type
	if decl.ID.Package != "" {
		owner = decl.ID.Package + "." + decl.ID.Type
	}
	if mark, ok := t.inheritedEntryMark(decl, owner, ".", map[string]bool{}); ok {
		return mark, true
	}
	for _, annotation := range decl.Annotations {
		if annotation == "Override" && !javaObjectMethods[BaseFunctionName(decl.ID.Name)] {
			if t.hasExternalSupertype(owner, isUserType, map[string]bool{}) {
				return EntryMark{Kind: RootKindFrameworkEntry}, true
			}
			break
		}
	}
	return t.javaSupertypeEntryMark(decl, owner, isUserType)
}

// hasExternalSupertype reports whether typeName extends or implements, directly
// or through application supertypes, a type outside the application, other
// than the JDK types application code calls itself (javaPlainPackages). An
// @Override method of such a type is a callback the outside code invokes.
func (t *Tracer) hasExternalSupertype(typeName string, isUserType func(string) bool, seen map[string]bool) bool {
	if seen[typeName] {
		return false
	}
	seen[typeName] = true
	supertypes := t.graph.SourceSupertypes[typeName]
	supertypes = append(supertypes[:len(supertypes):len(supertypes)], t.graph.TypeHierarchy[typeName]...)
	for _, entry := range supertypes {
		alternatives := strings.Split(entry, javaSupertypeAlternatives)
		if t.javaPlainSupertype(alternatives) {
			continue
		}
		for _, candidate := range alternatives {
			switch {
			case candidate == "" || candidate == javaObjectType || candidate == javaUnresolvableSupertype:
				continue
			case !isUserType(candidate):
				return true
			case t.hasExternalSupertype(candidate, isUserType, seen):
				return true
			}
		}
	}
	return false
}

// EntryPoint reports whether decl is a recognized entry point (main or
// framework_entry), the way a chain root is classified, and the catalog entry
// that recognized it. userPackages is the
// application's package set, or nil when the scan has no user code: types the
// scan declares then count as the application's own. It lets a producer record
// the kind next to the function, since only the scan that holds the entry-point
// catalog match and the type hierarchy can tell.
func (t *Tracer) EntryPoint(decl *FunctionDecl, userPackages map[string]bool) (EntryMark, bool) {
	return t.entryMark(decl, func(typeName string) bool { return t.isUserType(typeName, userPackages) })
}
