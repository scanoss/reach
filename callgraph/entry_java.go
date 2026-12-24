// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// Java entry points from the framework catalog (entrypoints/java): methods
// and constructors whose annotation a container reads by reflection, the
// constructors and initializer code of a class a container instantiates, and
// callbacks a container calls on a subtype of one of its types.

// javaAnnotationEntryMark returns the entry mark of the first annotation on a
// method declaration that the catalog names. An annotation is resolved to its
// type the way javac does: a qualified name as written, else a single-type
// import, else an on-demand import, else the file's own package. So
// @GetMapping counts only when the file imports it from Spring, and an
// annotation of the same simple name from another package does not.
func javaAnnotationEntryMark(node *sitter.Node, src []byte, analysis *FileAnalysis) (EntryMark, bool) {
	return javaCatalogAnnotationMark(node, src, analysis, entrypoints.ShapeDecorator)
}

// javaCatalogAnnotationMark returns the entry mark of the first annotation on
// a declaration that the catalog names in the given shape, resolved as
// javaAnnotationEntryMark describes.
func javaCatalogAnnotationMark(node *sitter.Node, src []byte, analysis *FileAnalysis, shape entrypoints.Shape) (EntryMark, bool) {
	catalog := entryCatalog()
	for _, written := range javaWrittenAnnotations(node, src) {
		simple := written[strings.LastIndex(written, ".")+1:]
		if !catalog.Named(entryLanguageJava, shape, simple) {
			continue
		}
		for _, pkg := range javaAnnotationPackages(written, analysis) {
			if entry, ok := catalog.Match(entryLanguageJava, shape, pkg, "", simple); ok {
				return catalogEntryMark(&entry), true
			}
		}
	}
	return EntryMark{}, false
}

// markJavaConstructionEntries roots the code that runs when a container
// creates an instance of a class no application code constructs. A class
// annotation the catalog names as a managed type (@Component, @Stateless,
// @ApplicationScoped) makes every constructor and the class's initializer code
// (<clinit>, which holds field initializers and initializer blocks) entry
// points. Without one, a constructor the catalog roots by its own annotation
// (@Inject, @Autowired) roots the initializer code too: constructing the class
// runs it.
func markJavaConstructionEntries(node *sitter.Node, src []byte, analysis *FileAnalysis, constructors, methods []*FunctionDecl) {
	mark, managed := javaCatalogAnnotationMark(node, src, analysis, entrypoints.ShapeManagedType)
	if managed {
		for _, decl := range constructors {
			markEntry(decl, mark)
		}
	} else {
		for _, decl := range constructors {
			if decl.EntryKind != "" {
				mark, managed = EntryMark{Kind: decl.EntryKind, Rule: decl.EntryRule, Framework: decl.EntryFramework}, true
				break
			}
		}
	}
	if !managed {
		return
	}
	for _, decl := range methods {
		if decl.FunctionType == functionTypeClassInit {
			markEntry(decl, mark)
		}
	}
}

// javaAnnotationPackages lists the packages an annotation name can denote,
// in javac's lookup order.
func javaAnnotationPackages(written string, analysis *FileAnalysis) []string {
	if dot := strings.LastIndex(written, "."); dot >= 0 {
		// @CommandLine.Command is a member of the imported CommandLine.
		head, _, _ := strings.Cut(written, ".")
		if pkg, ok := analysis.Imports[head]; ok {
			return []string{pkg + "." + written[:dot]}
		}
		return []string{written[:dot]}
	}
	if pkg, ok := analysis.Imports[written]; ok {
		return []string{pkg}
	}
	return append(append([]string(nil), analysis.WildcardImports...), analysis.PackagePath)
}

// javaSupertypeEntryMark reports whether decl is a callback a container
// calls on a subtype of one of its types, often written without @Override:
// a method the catalog names on a type that extends or implements, through
// application supertypes, a catalog type such as HttpServlet.
func (t *Tracer) javaSupertypeEntryMark(decl *FunctionDecl, owner string, isUserType func(string) bool) (EntryMark, bool) {
	catalog := entryCatalog()
	name := BaseFunctionName(decl.ID.Name)
	if !catalog.Named(entryLanguageJava, entrypoints.ShapeSupertype, name) {
		return EntryMark{}, false
	}
	for _, external := range t.externalSupertypes(owner, isUserType, map[string]bool{}) {
		dot := strings.LastIndex(external, ".")
		if dot < 0 {
			continue
		}
		if entry, ok := catalog.Match(entryLanguageJava, entrypoints.ShapeSupertype, external[:dot], external[dot+1:], name); ok &&
			(decl.Visibility == "public" || !slices.Contains(entry.Names, entrypoints.AnyName)) {
			return catalogEntryMark(&entry), true
		}
	}
	return EntryMark{}, false
}

// externalSupertypes lists the types outside the application that typeName
// extends or implements, directly or through application supertypes.
func (t *Tracer) externalSupertypes(typeName string, isUserType func(string) bool, seen map[string]bool) []string {
	if seen[typeName] {
		return nil
	}
	seen[typeName] = true
	supertypes := t.graph.SourceSupertypes[typeName]
	supertypes = append(supertypes[:len(supertypes):len(supertypes)], t.graph.TypeHierarchy[typeName]...)
	var out []string
	for _, entry := range supertypes {
		for _, candidate := range strings.Split(entry, javaSupertypeAlternatives) {
			switch {
			case candidate == "" || candidate == javaObjectType || candidate == javaUnresolvableSupertype:
			case !isUserType(candidate):
				out = append(out, candidate)
			default:
				out = append(out, t.externalSupertypes(candidate, isUserType, seen)...)
			}
		}
	}
	return out
}
