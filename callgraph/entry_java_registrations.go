// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"maps"
	"slices"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// Java entry points no annotation or supertype names: a method reference
// handed to a framework's registration call, a CDI observer, a method the
// JVM or a serverless runtime finds by its signature.

// javaRegisteredHandlers returns the methods a catalog registration call
// hands to the framework as method references: router.get("/x").handler(
// this::list), app.get("/x", Users::list). The call is the framework's when
// the file imports it: the receiver is often a parameter or the result of a
// fluent chain. A lambda needs no mark, since its calls belong to the method
// that registers it.
func (p *JavaParser) javaRegisteredHandlers(node *sitter.Node, src []byte, filePath string, analysis *FileAnalysis, currentClass string, varTypes map[string]string) []EntryRef {
	name, arguments := node.ChildByFieldName("name"), node.ChildByFieldName("arguments")
	if name == nil || arguments == nil {
		return nil
	}
	method := name.Content(src)
	if !entryCatalog().Named(entryLanguageJava, entrypoints.ShapeRegistrationCall, method) {
		return nil
	}
	entry, ok := javaRegistrationEntry(method, analysis)
	if !ok || (entry.Path == entrypoints.PathRequired && arguments.NamedChildCount() < 2) {
		return nil
	}
	mark := catalogEntryMark(&entry)
	var refs []EntryRef
	for i := 0; i < int(arguments.NamedChildCount()); i++ {
		argument := arguments.NamedChild(i)
		if argument.Type() != javaNodeMethodReference {
			continue
		}
		if call := p.parseMethodReference(argument, src, filePath, analysis, currentClass, varTypes); call != nil && call.Callee.Type != "" {
			refs = append(refs, EntryRef{Function: call.Callee, Overloads: true, Mark: mark})
		}
	}
	return refs
}

// javaRegistrationEntry returns the registration entry for method of a
// framework the file imports.
func javaRegistrationEntry(method string, analysis *FileAnalysis) (entrypoints.Entry, bool) {
	packages := slices.Sorted(maps.Values(analysis.Imports))
	packages = append(append(packages, analysis.WildcardImports...), analysis.StaticWildcardImports...)
	for _, pkg := range slices.Compact(packages) {
		if entry, ok := entryCatalog().Match(entryLanguageJava, entrypoints.ShapeRegistrationCall, pkg, "", method); ok {
			return entry, true
		}
	}
	return entrypoints.Entry{}, false
}

// javaParameterAnnotations are the annotations that make a method an entry
// point from one of its parameters: a CDI observer or disposer.
var javaParameterAnnotations = map[string]bool{"Observes": true, "ObservesAsync": true, "Disposes": true}

// javaParameterEntryMark returns the mark of a method one of whose parameters
// carries such an annotation.
func javaParameterEntryMark(node *sitter.Node, src []byte, analysis *FileAnalysis) (EntryMark, bool) {
	list := node.ChildByFieldName("parameters")
	if list == nil {
		return EntryMark{}, false
	}
	for i := 0; i < int(list.NamedChildCount()); i++ {
		parameter := list.NamedChild(i)
		for _, annotation := range javaDeclaredAnnotations(parameter, src) {
			if !javaParameterAnnotations[annotation] {
				continue
			}
			if mark, ok := javaCatalogAnnotationMark(parameter, src, analysis, entrypoints.ShapeDecorator); ok {
				return mark, true
			}
		}
	}
	return EntryMark{}, false
}

const awsLambdaJavaRuntime = "com.amazonaws.services.lambda.runtime"

// javaSignatureEntryMark recognizes a method its caller finds by name and
// signature: the premain or agentmain of a JVM agent, and an AWS Lambda
// handler that implements no interface, a public method whose last parameter
// is the runtime's Context.
func javaSignatureEntryMark(decl *FunctionDecl, analysis *FileAnalysis) (EntryMark, bool) {
	count := len(decl.Parameters)
	switch name := BaseFunctionName(decl.ID.Name); {
	case (name == "premain" || name == "agentmain") && decl.Static && (count == 1 || count == 2) && decl.Parameters[0].Type == "String":
		return EntryMark{Kind: RootKindFrameworkEntry, Rule: "jvm/agent", Framework: "jvm"}, true
	case decl.Visibility == "public" && !decl.Abstract && (count == 2 || count == 3) &&
		decl.Parameters[count-1].Type == "Context" && analysis.Imports["Context"] == awsLambdaJavaRuntime:
		return EntryMark{Kind: RootKindFrameworkEntry, Rule: "aws-lambda/context-handler", Framework: "aws-lambda"}, true
	}
	return EntryMark{}, false
}

// javaTestPackages are the packages whose annotations mark test code.
var javaTestPackages = []string{"org.junit", "junit", "org.testng"}

// javaForeignTestAnnotations reports a method whose test-like annotations
// all come from a package that is no test library: AspectJ's @Before and
// @After have JUnit's names.
func javaForeignTestAnnotations(node *sitter.Node, src []byte, analysis *FileAnalysis) bool {
	foreign := false
	for _, written := range javaWrittenAnnotations(node, src) {
		if !testAnnotations[written[strings.LastIndex(written, ".")+1:]] {
			continue
		}
		packages := javaAnnotationPackages(written, analysis)
		imported := false
		for _, pkg := range packages {
			for _, test := range javaTestPackages {
				if pkg == test || strings.HasPrefix(pkg, test+".") {
					return false
				}
			}
			imported = imported || pkg != analysis.PackagePath
		}
		if !imported {
			return false
		}
		foreign = true
	}
	return foreign
}

// javaObjectMethods are the methods of java.lang.Object a class overrides.
var javaObjectMethods = map[string]bool{
	"toString": true, "equals": true, "hashCode": true, "clone": true, "finalize": true,
}

// javaPlainPackages hold types whose methods the application's own code
// calls (Comparable, AutoCloseable, Iterator, Supplier), so overriding one
// says nothing about a framework. What the JDK itself runs of them is in the
// catalog (java/jdk-runnables).
var javaPlainPackages = map[string]bool{"java.lang": true, "java.util": true, "java.util.function": true}

var javaPlainTypes = map[string]bool{"java.io.Closeable": true, "java.io.Flushable": true, "java.io.Serializable": true}

// javaPlainSupertype reports a supertype, written as the names it may
// resolve to, that is one of those types.
func (t *Tracer) javaPlainSupertype(alternatives []string) bool {
	for _, name := range alternatives {
		if _, declared := t.graph.SourceSupertypes[name]; declared {
			return false
		}
	}
	for _, name := range alternatives {
		if simple, ok := strings.CutPrefix(name, javaLangPackage+"."); ok && javaLangTypes[simple] {
			// An unqualified name the file imports nowhere.
			return true
		}
	}
	for _, name := range alternatives {
		dot := strings.LastIndex(name, ".")
		if dot < 0 || (!javaPlainPackages[name[:dot]] && !javaPlainTypes[name]) {
			return false
		}
	}
	return true
}
