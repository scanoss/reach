// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"path/filepath"
	"slices"
	"strings"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// C# entry points from the framework catalog (entrypoints/csharp): the
// actions of a controller and the lifecycle methods of a hosted service,
// which the framework finds through the type's base and calls by reflection.

// isCSharpDeclaration reports a declaration of a C# source file, whose entry
// points come from the C# catalog and never the Java one.
func isCSharpDeclaration(decl *FunctionDecl) bool {
	return strings.EqualFold(filepath.Ext(decl.FilePath), ".cs")
}

// csharpIsAction reports a method a controller exposes as an action: public,
// an instance method, neither a constructor, a property nor a synthetic
// declaration, and not marked [NonAction].
func csharpIsAction(decl *FunctionDecl) bool {
	return decl.Visibility == "public" && !decl.Static && decl.FunctionType == "method" &&
		!implicitRoot(decl) && !slices.Contains(decl.Annotations, "NonAction")
}

// csharpSupertypeEntryMark reports a method the catalog names on a type
// that derives, through application bases, from a catalog type such as
// ControllerBase or BackgroundService. An entry whose names are "*" takes
// the type's actions (csharpIsAction).
func (t *Tracer) csharpSupertypeEntryMark(decl *FunctionDecl, isUserType func(string) bool) (EntryMark, bool) {
	if decl.Static || decl.ID.Type == "" || decl.FunctionType != "method" {
		return EntryMark{}, false
	}
	owner := csharpJoin(decl.ID.Package, decl.ID.Type)
	if mark, ok := t.inheritedEntryMark(decl, owner, csharpSeparator, map[string]bool{}); ok {
		return mark, true
	}
	catalog := entryCatalog()
	name := BaseFunctionName(decl.ID.Name)
	named := catalog.Named(entryLanguageCSharp, entrypoints.ShapeSupertype, name)
	if !named && !decl.csharpOverride {
		return EntryMark{}, false
	}
	externals := t.csharpExternalSupertypes(owner, isUserType, map[string]bool{})
	for _, external := range externals {
		if !named {
			break
		}
		dot := strings.LastIndex(external, csharpSeparator)
		if dot < 0 {
			continue
		}
		entry, ok := catalog.Match(entryLanguageCSharp, entrypoints.ShapeSupertype, external[:dot], external[dot+1:], name)
		if ok && (slices.Contains(entry.Names, name) || csharpIsAction(decl)) {
			return catalogEntryMark(&entry), true
		}
	}
	return csharpOverrideEntryMark(decl, externals)
}

// inheritedEntryMark returns the mark of the method decl implements in an
// interface or a base class of the application, owner's: a JAX-RS or Spring
// MVC interface whose methods carry the annotations, a WCF contract.
func (t *Tracer) inheritedEntryMark(decl *FunctionDecl, owner, separator string, seen map[string]bool) (EntryMark, bool) {
	if seen[owner] {
		return EntryMark{}, false
	}
	seen[owner] = true
	for _, entry := range t.graph.SourceSupertypes[owner] {
		for _, supertype := range strings.Split(entry, javaSupertypeAlternatives) {
			if _, declared := t.graph.SourceSupertypes[supertype]; !declared {
				continue
			}
			id := FunctionID{Type: supertype, Name: decl.ID.Name}
			if dot := strings.LastIndex(supertype, separator); dot >= 0 {
				id.Package, id.Type = supertype[:dot], supertype[dot+1:]
			}
			if base := t.graph.Functions[id.String()]; base != nil && base.EntryKind != "" && base.Abstract {
				return EntryMark{Kind: base.EntryKind, Rule: base.EntryRule, Route: base.EntryRoute, Framework: base.EntryFramework, HTTP: base.EntryHTTP}, true
			}
			if mark, ok := t.inheritedEntryMark(decl, supertype, separator, seen); ok {
				return mark, true
			}
		}
	}
	return EntryMark{}, false
}

// csharpExternalSupertypes lists the types outside the application that
// typeName derives from, directly or through application bases. A base is
// recorded under every namespace that could declare it; one the application
// declares shadows the others of its name, as the enclosing namespace
// shadows a using in C#'s lookup.
func (t *Tracer) csharpExternalSupertypes(typeName string, isUserType func(string) bool, seen map[string]bool) []string {
	if seen[typeName] {
		return nil
	}
	seen[typeName] = true
	supertypes := t.graph.SourceSupertypes[typeName]
	supertypes = append(supertypes[:len(supertypes):len(supertypes)], t.graph.TypeHierarchy[typeName]...)
	declared := map[string]bool{}
	for _, candidate := range supertypes {
		if _, ok := t.graph.SourceSupertypes[candidate]; ok {
			declared[candidate[strings.LastIndex(candidate, csharpSeparator)+1:]] = true
		}
	}
	var out []string
	for _, candidate := range supertypes {
		switch {
		case candidate == "":
		case !isUserType(candidate):
			if !declared[candidate[strings.LastIndex(candidate, csharpSeparator)+1:]] {
				out = append(out, candidate)
			}
		default:
			out = append(out, t.csharpExternalSupertypes(candidate, isUserType, seen)...)
		}
	}
	return out
}
