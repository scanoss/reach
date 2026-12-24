// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// Entry points of Python code: what a web framework, a task queue, a CLI
// framework or the interpreter calls. The frameworks and the names they
// declare are the catalog's (entrypoints/python); this file recognizes the
// shapes: a decorator from the framework, a URL pattern call, a method of a
// class whose base comes from the framework. The __main__ guard and the
// console scripts a project manifest names are Python semantics and stay
// here.

const (
	pythonDecoratedDefinition = "decorated_definition"
	pythonAttribute           = "attribute"
	pythonKeywordArgument     = "keyword_argument"
)

// pythonEntryScope is what one file's names are bound to: the module a
// module-level name's value comes from, through the file's imports.
type pythonEntryScope struct {
	analysis *FileAnalysis
	// origins maps a module-level name to the module its value comes from:
	// app = Flask(__name__) binds app to flask.Flask, and a function a click
	// decorator makes, def cli() under @click.group(), binds cli to click.
	origins map[string]string
	// locals is origins for the names bound inside functions and blocks.
	locals map[string]string
	// receivers holds, by the line of the def, a decorator on a value of
	// another module (from shop import app; @app.route("/")).
	receivers map[int]EntryRef
	// djangoMiddleware holds the classes built with get_response.
	djangoMiddleware map[string]bool
	// bases maps a class the file declares to its bases as written.
	bases map[string][]string
	// prefixes maps a module-level router to the literal prefix it was built with:
	// bp = Blueprint(..., url_prefix="/users"), router = APIRouter(prefix="/items").
	// A prefix that is not a literal maps to "": the router's routes are unknown.
	prefixes map[string]string
}

// applyPythonEntryRules marks the file's entry points: functions with a
// catalog decorator, the catalog methods of a class-based view, the module a
// __main__ guard runs, and the console_scripts functions of the project
// manifest. Views a URL pattern names by reference may live in another
// module, so they become EntryRefs.
func applyPythonEntryRules(root *sitter.Node, src []byte, filePath, packagePath string, analysis *FileAnalysis) {
	scope := &pythonEntryScope{analysis: analysis, origins: make(map[string]string), bases: make(map[string][]string), prefixes: make(map[string]string), locals: make(map[string]string), receivers: make(map[int]EntryRef)}
	for i := range analysis.Functions {
		if decl := &analysis.Functions[i]; decl.ID.Type != "" && decl.FilePath == filePath {
			scope.bases[decl.ID.Type] = decl.OwnerBases
		}
	}
	marks := make(map[int]EntryMark)
	scope.bindModuleNames(root, src)
	scope.bindLocalNames(root, src)
	scope.findDjangoMiddleware()
	scope.decoratedEntries(root, src, marks)
	module := pythonModuleDottedPath(filePath, packagePath)
	runsAsMain := pythonHasMainGuard(root, src)
	isScript := pythonRunsAsScript(filePath, src)
	// A directory-restricted entry reads the file's place inside the scanned
	// tree, which the package path spells; the absolute path would also match
	// a directory above the scan root.
	treePath := strings.ReplaceAll(packagePath, ".", "/") + "/" + filepath.Base(filePath)
	lambdaHandlers := lambdaHandlerMarks(filePath)
	for i := range analysis.Functions {
		decl := &analysis.Functions[i]
		if decl.FilePath != filePath {
			continue
		}
		switch {
		case (decl.ID.Name == moduleInitMethodName && (runsAsMain || isScript)) || (decl.ID.Name == pythonMainName && runsAsMain):
			markEntry(decl, EntryMark{Kind: RootKindMain})
		case marks[decl.StartLine].Kind != "":
			markEntry(decl, marks[decl.StartLine])
		case decl.ID.Type != "":
			if mark, ok := scope.supertypeEntryMark(decl.ID.Type, decl.ID.Name, treePath, map[string]bool{}); ok {
				markEntry(decl, mark)
			}
		case scope.receivers[decl.StartLine].Receiver != (receiverRef{}):
		default:
			if mark, ok := scope.fileConventionMark(decl.ID.Name, treePath); ok {
				markEntry(decl, mark)
			} else if mark, ok := lambdaHandlers[decl.ID.Name]; ok {
				markEntry(decl, mark)
			}
		}
		if ref := scope.receivers[decl.StartLine]; ref.Receiver != (receiverRef{}) && decl.EntryKind == "" && !implicitRoot(decl) {
			ref.Function = decl.ID
			analysis.EntryRefs = append(analysis.EntryRefs, ref)
		} else if mark, ok := scope.pythonProtocolMark(decl); ok {
			markEntry(decl, mark)
		}
	}
	analysis.EntryRefs = append(analysis.EntryRefs, scope.registeredViews(root, src, module)...)
	analysis.EntryRefs = append(analysis.EntryRefs, scope.errorHandlerRefs(root, src, module)...)
	analysis.EntryRefs = append(analysis.EntryRefs, pythonConsoleScriptRefs(filePath)...)
	analysis.valueOrigins = scope.exportedValues(module, filepath.Base(filePath) == pythonInitPyFileName)
}

// fileConventionMark returns the mark of a module-level function a tool
// finds by where its file is and the name it has, as the upgrade of an
// alembic migration under versions/. The file must import a module of the
// entry's from list, so a versions/ directory of a project without the tool
// is nothing special. treePath is the file's path inside the scanned tree.
func (s *pythonEntryScope) fileConventionMark(name, treePath string) (EntryMark, bool) {
	slashed := "/" + strings.TrimPrefix(treePath, "/")
	stem := strings.TrimSuffix(filepath.Base(slashed), filepath.Ext(slashed))
	for _, entry := range entryCatalog().Entries(entryLanguagePython, entrypoints.ShapeFileConvention) {
		if !entry.HasName(name) ||
			(entry.Directory != "" && !strings.Contains(slashed, "/"+entry.Directory+"/")) ||
			(len(entry.Files) > 0 && !slices.Contains(entry.Files, stem)) ||
			!s.importsAny(entry.From) {
			continue
		}
		return catalogEntryMark(&entry), true
	}
	return EntryMark{}, false
}

// importsAny reports whether the file imports one of modules or a
// submodule of one.
func (s *pythonEntryScope) importsAny(modules []string) bool {
	for _, imported := range s.analysis.Imports {
		for _, module := range modules {
			if imported == module || strings.HasPrefix(imported, module+".") {
				return true
			}
		}
	}
	return false
}

// pythonConsoleScriptRefs names the functions the nearest manifest lists as
// console scripts. The manifest spells a module as the project's own code is
// imported (pkg.cli), while the graph keys a manifest-named project's modules
// under its root module (probe.pkg.cli), so the build resolves each reference
// against either spelling rather than this file matching its own module.
func pythonConsoleScriptRefs(filePath string) []EntryRef {
	var refs []EntryRef
	for module, functions := range pythonConsoleScripts(filePath) {
		for function, kind := range functions {
			refs = append(refs, EntryRef{Function: FunctionID{Package: module, Name: function}, Module: true, Mark: EntryMark{Kind: kind}})
		}
	}
	return refs
}

// nameOrigin returns the module a name's value comes from: the module an
// import names (with the imported name for a from-import, so from flask
// import Flask gives flask.Flask), else a module-level binding.
func (s *pythonEntryScope) nameOrigin(name string) string {
	if module, ok := s.analysis.Imports[name]; ok {
		if s.analysis.FromImports[name] {
			return module + "." + pythonImportedName(s.analysis, name)
		}
		return module
	}
	if origin, ok := s.origins[name]; ok {
		return origin
	}
	return s.locals[name]
}

// exprOrigin returns the module an expression's value comes from: a name, an
// attribute of one (flask.Flask), or a call of either (Flask(__name__)).
func (s *pythonEntryScope) exprOrigin(expr *sitter.Node, src []byte) string {
	if expr == nil {
		return ""
	}
	switch expr.Type() {
	case goNodeIdentifier:
		return s.nameOrigin(expr.Content(src))
	case pythonAttribute:
		if object := s.exprOrigin(expr.ChildByFieldName("object"), src); object != "" {
			if attribute := expr.ChildByFieldName("attribute"); attribute != nil {
				return object + "." + attribute.Content(src)
			}
		}
	case pythonNodeCall:
		return s.exprOrigin(expr.ChildByFieldName("function"), src)
	}
	return ""
}

// target returns the module and name a decorator or callee denotes: for
// @app.route the origin of app and route, for a bare @shared_task the module
// it is imported from and the name it has there.
func (s *pythonEntryScope) target(expr *sitter.Node, src []byte) (module, name string) {
	if expr != nil && expr.Type() == pythonNodeCall {
		expr = expr.ChildByFieldName("function")
	}
	if expr == nil {
		return "", ""
	}
	switch expr.Type() {
	case goNodeIdentifier:
		local := expr.Content(src)
		if !s.analysis.FromImports[local] {
			return "", ""
		}
		return s.analysis.Imports[local], pythonImportedName(s.analysis, local)
	case pythonAttribute:
		attribute := expr.ChildByFieldName("attribute")
		if attribute == nil {
			return "", ""
		}
		return s.exprOrigin(expr.ChildByFieldName("object"), src), attribute.Content(src)
	}
	return "", ""
}

// bindModuleNames records, in source order, the origin of each module-level
// assignment and of each function a catalog decorator makes, so a later
// @app.get or @cli.command resolves.
func (s *pythonEntryScope) bindModuleNames(root *sitter.Node, src []byte) {
	for i := 0; i < int(root.NamedChildCount()); i++ {
		stmt := root.NamedChild(i)
		switch stmt.Type() {
		case nodeExpressionStatement:
			if stmt.NamedChildCount() > 0 && stmt.NamedChild(0).Type() == "assignment" {
				s.bindAssignment(stmt.NamedChild(0), src)
			}
		case pythonDecoratedDefinition:
			s.bindDecoratedFunction(stmt, src)
		}
	}
}

// bindAssignment binds name = value to the origin of value.
func (s *pythonEntryScope) bindAssignment(assign *sitter.Node, src []byte) {
	left := assign.ChildByFieldName("left")
	if left == nil || left.Type() != goNodeIdentifier {
		return
	}
	right := assign.ChildByFieldName("right")
	if origin := s.exprOrigin(right, src); origin != "" {
		s.origins[left.Content(src)] = origin
	}
	if right != nil && right.Type() == pythonNodeCall {
		if prefix, ok := pythonRouterPrefix(right.ChildByFieldName("arguments"), src); ok {
			s.prefixes[left.Content(src)] = prefix
		}
	}
}

// pythonRouterPrefix reads the url_prefix= or prefix= keyword of a router's constructor: its
// literal value, or "" when it is not a literal. ok is false without the keyword.
func pythonRouterPrefix(args *sitter.Node, src []byte) (prefix string, ok bool) {
	if args == nil {
		return "", false
	}
	for i := 0; i < int(args.NamedChildCount()); i++ {
		arg := args.NamedChild(i)
		if arg.Type() != pythonKeywordArgument {
			continue
		}
		keyword, value := arg.ChildByFieldName("name"), arg.ChildByFieldName("value")
		if keyword == nil || value == nil || (keyword.Content(src) != "url_prefix" && keyword.Content(src) != "prefix") {
			continue
		}
		literal, isLiteral := pythonLiteralStringContent(value, src)
		if !isLiteral {
			return "", true
		}
		return literal, true
	}
	return "", false
}

// withPrefix adds the prefix of the router a route is declared on (bp in @bp.get("/x")). A route
// on a router whose prefix is not a literal is unknown.
func (s *pythonEntryScope) withPrefix(expr *sitter.Node, src []byte, route string) string {
	if expr != nil && expr.Type() == pythonNodeCall {
		expr = expr.ChildByFieldName("function")
	}
	if expr == nil || expr.Type() != pythonAttribute {
		return route
	}
	object := expr.ChildByFieldName("object")
	if object == nil || object.Type() != goNodeIdentifier {
		return route
	}
	prefix, ok := s.prefixes[object.Content(src)]
	switch {
	case !ok:
		return route
	case prefix == "":
		return ""
	}
	return joinRoute(prefix, route)
}

// bindDecoratedFunction binds a function a catalog decorator makes to the
// decorator's module: def cli() under @click.group() is a click group, so
// @cli.command() is a click command.
func (s *pythonEntryScope) bindDecoratedFunction(decorated *sitter.Node, src []byte) {
	definition := decorated.ChildByFieldName("definition")
	if definition == nil || definition.Type() != pythonNodeFunctionDefinition {
		return
	}
	name := definition.ChildByFieldName("name")
	if module, _, _ := s.decoratorEntry(decorated, src); module != "" && name != nil {
		s.origins[name.Content(src)] = module
	}
}

// decoratedEntries records, by the line of the def, each function a catalog
// decorator makes an entry point, at any depth.
func (s *pythonEntryScope) decoratedEntries(node *sitter.Node, src []byte, marks map[int]EntryMark) {
	if node.Type() == pythonDecoratedDefinition {
		definition := node.ChildByFieldName("definition")
		if definition != nil && definition.Type() == pythonNodeFunctionDefinition {
			if _, mark, ok := s.decoratorEntry(node, src); ok {
				marks[int(definition.StartPoint().Row)+1] = mark
			}
		}
	}
	for i := 0; i < int(node.NamedChildCount()); i++ {
		s.decoratedEntries(node.NamedChild(i), src, marks)
	}
}

// decoratorEntry returns the first decorator of a decorated definition that
// the catalog names for the module it comes from.
func (s *pythonEntryScope) decoratorEntry(decorated *sitter.Node, src []byte) (string, EntryMark, bool) {
	catalog := entryCatalog()
	for i := 0; i < int(decorated.NamedChildCount()); i++ {
		decorator := decorated.NamedChild(i)
		if decorator.Type() != "decorator" || decorator.NamedChildCount() == 0 {
			continue
		}
		module, name := s.target(decorator.NamedChild(0), src)
		if entry, ok := catalog.Match(entryLanguagePython, entrypoints.ShapeDecorator, module, "", name); ok {
			mark := catalogEntryMark(&entry)
			mark.Route = s.withPrefix(decorator.NamedChild(0), src, pythonDecoratorRoute(decorator.NamedChild(0), name, src))
			mark.HTTP = isHTTPRoute(name)
			return module, mark, true
		}
		if receiver, ok := pythonReceiver(module, name, entrypoints.ShapeDecorator, false); ok {
			definition := decorated.ChildByFieldName("definition")
			s.receivers[int(definition.StartPoint().Row)+1] = EntryRef{Receiver: receiver, Mark: EntryMark{
				Route: s.withPrefix(decorator.NamedChild(0), src, pythonDecoratorRoute(decorator.NamedChild(0), name, src)),
				HTTP:  isHTTPRoute(name),
			}}
			return module, EntryMark{}, false
		}
	}
	return "", EntryMark{}, false
}

// supertypeEntryMark reports whether method of class is one a framework
// dispatcher calls: a catalog method of a class whose base, directly or
// through a class of the same file, is a catalog type (a Django View, a
// Flask MethodView). The class body (<clinit>) of a Django Migration under a
// migrations directory counts too: the migration loader runs it.
func (s *pythonEntryScope) supertypeEntryMark(class, method, filePath string, seen map[string]bool) (EntryMark, bool) {
	catalog := entryCatalog()
	if seen[class] || !catalog.Named(entryLanguagePython, entrypoints.ShapeSupertype, method) {
		return EntryMark{}, false
	}
	seen[class] = true
	for _, base := range s.bases[class] {
		module, typeName := s.baseType(base)
		if entry, ok := catalog.MatchInFile(entryLanguagePython, entrypoints.ShapeSupertype, module, typeName, method, filePath); ok {
			return catalogEntryMark(&entry), true
		}
		if _, local := s.bases[base]; local {
			if mark, ok := s.supertypeEntryMark(base, method, filePath, seen); ok {
				return mark, true
			}
		}
	}
	return EntryMark{}, false
}

// baseType resolves a base class as written to its module and name:
// View from django.views import View is django.views and View, and
// generic.ListView from django.views import generic is django.views.generic
// and ListView.
func (s *pythonEntryScope) baseType(base string) (module, typeName string) {
	dot := strings.LastIndex(base, ".")
	if dot < 0 {
		if !s.analysis.FromImports[base] {
			return "", ""
		}
		return s.analysis.Imports[base], pythonImportedName(s.analysis, base)
	}
	head, rest, _ := strings.Cut(base[:dot], ".")
	module = s.nameOrigin(head)
	if module != "" && rest != "" {
		module += "." + rest
	}
	return module, base[dot+1:]
}

// pythonMainName is the synthetic function holding the body of a module's
// `if __name__ == "__main__":` guards: the code that runs only when the file
// is the script being run. Its name starts with "<", so it is an implicit
// root like <module>.
const pythonMainName = "<main>"

// pythonHasMainGuard reports an `if __name__ == "__main__":` at module level.
func pythonHasMainGuard(root *sitter.Node, src []byte) bool {
	return len(pythonMainGuardSpans(root, src)) > 0
}

// pythonMainGuardSpans returns the line spans (1-based, inclusive) of the
// module-level `if __name__ == "__main__":` statements, condition included.
// An else branch is left out: it runs on import.
func pythonMainGuardSpans(root *sitter.Node, src []byte) [][2]int {
	var out [][2]int
	for i := 0; i < int(root.NamedChildCount()); i++ {
		stmt := root.NamedChild(i)
		if stmt.Type() != nodeIfStatement {
			continue
		}
		condition := stmt.ChildByFieldName("condition")
		if condition == nil {
			continue
		}
		text := strings.ReplaceAll(strings.Join(strings.Fields(condition.Content(src)), ""), "'", `"`)
		text = strings.Trim(text, "()")
		if text != `__name__=="__main__"` && text != `"__main__"==__name__` {
			continue
		}
		end := int(stmt.EndPoint().Row) + 1
		if body := stmt.ChildByFieldName("consequence"); body != nil {
			end = int(body.EndPoint().Row) + 1
		}
		out = append(out, [2]int{int(stmt.StartPoint().Row) + 1, end})
	}
	return out
}

// splitPythonMainGuard moves the calls of module's <module> that sit in a
// `__main__` guard to a <main> of their own, and returns it (nil when the
// module has no guarded call). Importing a module runs <module> only: a
// chain through the guard would say an import runs the script.
func splitPythonMainGuard(root *sitter.Node, src []byte, module *FunctionDecl) *FunctionDecl {
	spans := pythonMainGuardSpans(root, src)
	if len(spans) == 0 {
		return nil
	}
	var kept, guarded []FunctionCall
	for _, call := range module.Calls {
		if pythonLineIn(spans, call.Line) {
			guarded = append(guarded, call)
		} else {
			kept = append(kept, call)
		}
	}
	main := &FunctionDecl{
		ID:            FunctionID{Package: module.ID.Package, Name: pythonMainName},
		FilePath:      module.FilePath,
		StartLine:     spans[0][0],
		EndLine:       spans[len(spans)-1][1],
		OwnerType:     module.OwnerType,
		OwnerName:     module.OwnerName,
		FunctionType:  module.FunctionType,
		Calls:         guarded,
		LocalBindings: module.LocalBindings,
	}
	module.Calls = kept
	return main
}

// registeredViews returns the views a catalog registration call names by
// reference, as Django's path("x/", views.index) or path("x/", index), or
// Flask's app.add_url_rule("/x", view_func=index). The call must come from
// the framework (from django.urls import path, app = Flask(__name__)), and
// its first argument must be the pattern when the entry requires one.
func (s *pythonEntryScope) registeredViews(root *sitter.Node, src []byte, module string) []EntryRef {
	catalog := entryCatalog()
	var refs []EntryRef
	var walk func(node *sitter.Node)
	walk = func(node *sitter.Node) {
		if node.Type() == pythonNodeCall {
			refs = append(refs, s.registrationRefs(catalog, node, src, module)...)
		}
		for i := 0; i < int(node.NamedChildCount()); i++ {
			walk(node.NamedChild(i))
		}
	}
	walk(root)
	return refs
}

func (s *pythonEntryScope) registrationRefs(catalog *entrypoints.Catalog, call *sitter.Node, src []byte, module string) []EntryRef {
	args := call.ChildByFieldName("arguments")
	if args == nil || args.NamedChildCount() == 0 {
		return nil
	}
	function := call.ChildByFieldName("function")
	callee, name := s.target(function, src)
	entry, ok := catalog.Match(entryLanguagePython, entrypoints.ShapeRegistrationCall, callee, "", name)
	if !ok && callee == "" && function != nil && function.Type() == pythonAttribute {
		// app.router.add_get("/", index) on an app passed in as a parameter.
		entry, ok = catalog.MatchAnyReceiver(entryLanguagePython, entrypoints.ShapeRegistrationCall, name)
	}
	hasPath := args.NamedChild(0).Type() == nodeStringNode
	var receiver receiverRef
	mark := catalogEntryMark(&entry)
	if !ok {
		if receiver, ok = pythonReceiver(callee, name, entrypoints.ShapeRegistrationCall, hasPath); !ok {
			return nil
		}
		mark = EntryMark{}
	} else if entry.Path == entrypoints.PathRequired && !hasPath {
		return nil
	}
	mark.Route = s.withPrefix(function, src, pythonCallRoute(args, name, src))
	mark.HTTP = isHTTPRoute(name)
	var refs []EntryRef
	for i := 0; i < int(args.NamedChildCount()); i++ {
		for _, ref := range s.handlerRefs(args.NamedChild(i), src, module, 0) {
			ref.Mark, ref.Receiver = mark, receiver
			refs = append(refs, ref)
		}
	}
	return refs
}

// viewReference names the function an argument refers to: a name of the
// module or one it imports, or an attribute of an imported module.
func (s *pythonEntryScope) viewReference(view *sitter.Node, src []byte, module string) (EntryRef, bool) {
	if view == nil {
		return EntryRef{}, false
	}
	analysis := s.analysis
	ref := EntryRef{Module: true}
	switch view.Type() {
	case goNodeIdentifier:
		target := view.Content(src)
		ref.Function = FunctionID{Package: module, Name: target}
		if imported, ok := analysis.Imports[target]; ok {
			ref.Function = FunctionID{Package: imported, Name: pythonImportedName(analysis, target)}
		}
	case pythonAttribute:
		object := view.ChildByFieldName("object")
		attribute := view.ChildByFieldName("attribute")
		if object == nil || attribute == nil || object.Type() != goNodeIdentifier {
			return EntryRef{}, false
		}
		imported, ok := analysis.Imports[object.Content(src)]
		if !ok {
			return EntryRef{}, false
		}
		if analysis.FromImports[object.Content(src)] {
			// from . import views: the module is a member of the package.
			imported = imported + "." + pythonImportedName(analysis, object.Content(src))
		}
		ref.Function = FunctionID{Package: imported, Name: attribute.Content(src)}
	default:
		return EntryRef{}, false
	}
	return ref, true
}

// pythonManifest is what the nearest project manifest says about entry
// points.
type pythonManifest struct {
	// scripts maps a module to the functions the manifest names in it:
	// RootKindMain for a console or GUI script, RootKindFrameworkEntry for
	// any other entry-point group, which another program loads.
	scripts map[string]map[string]RootKind
	// packaged says the project is built into a package others install: a
	// pyproject.toml with a [build-system], or a setup.py or setup.cfg.
	packaged bool
}

// pythonConsoleScripts maps each module the nearest project manifest names
// in an entry point to the functions it names: [project.scripts],
// [project.gui-scripts], [project.entry-points.*], [tool.poetry.scripts] and
// [tool.poetry.plugins.*] in pyproject.toml, [options.entry_points] in
// setup.cfg, and "name = module:function" strings in setup.py.
func pythonConsoleScripts(filePath string) map[string]map[string]RootKind {
	return nearestPythonManifest(filepath.Dir(filePath)).scripts
}

var (
	pythonManifests sync.Map
	// pythonScriptEntry matches `name = "module:function"` and its unquoted
	// setup.cfg form.
	pythonScriptEntry = regexp.MustCompile(`^\s*["']?[\w.-]+["']?\s*=\s*["']?([\w.]+)\s*:\s*(\w+)`)
	// pythonSetupPyEntry matches a "name = module:function" string literal.
	pythonSetupPyEntry = regexp.MustCompile(`["']\s*[\w.-]+\s*=\s*([\w.]+)\s*:\s*(\w+)`)
	// pythonEntryGroup matches the header of a pyproject.toml entry-point
	// group, without spaces.
	pythonEntryGroup = regexp.MustCompile(`^\[(?:project\.entry-points|tool\.poetry\.plugins)\.["']?([^"'\]]+)["']?\]`)
	// pythonSetupGroup matches the line that opens a group in setup.cfg.
	pythonSetupGroup = regexp.MustCompile(`^([\w.-]+)\s*=\s*$`)
)

func nearestPythonManifest(dir string) pythonManifest {
	if cached, ok := pythonManifests.Load(dir); ok {
		manifest, _ := cached.(pythonManifest)
		return manifest
	}
	manifest, found := readPythonManifests(dir)
	if !found {
		if parent := filepath.Dir(dir); parent != dir {
			manifest = nearestPythonManifest(parent)
		}
	}
	pythonManifests.Store(dir, manifest)
	return manifest
}

func readPythonManifests(dir string) (pythonManifest, bool) {
	manifest := pythonManifest{scripts: make(map[string]map[string]RootKind)}
	add := func(module, function string, kind RootKind) {
		if manifest.scripts[module] == nil {
			manifest.scripts[module] = make(map[string]RootKind)
		}
		if manifest.scripts[module][function] != RootKindMain {
			manifest.scripts[module][function] = kind
		}
	}
	found := false
	for _, name := range []string{"pyproject.toml", "setup.cfg"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			continue
		}
		found = true
		manifest.packaged = manifest.packaged || name == "setup.cfg"
		var kind RootKind
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.HasPrefix(trimmed, "[") {
				kind = pythonScriptSection(trimmed)
				manifest.packaged = manifest.packaged || strings.HasPrefix(trimmed, "[build-system]")
				continue
			}
			if kind == "" {
				continue
			}
			if group := pythonSetupGroup.FindStringSubmatch(trimmed); group != nil {
				kind = pythonGroupKind(group[1])
				continue
			}
			if m := pythonScriptEntry.FindStringSubmatch(strings.TrimPrefix(trimmed, "console_scripts =")); m != nil {
				add(m[1], m[2], kind)
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(dir, "setup.py")); err == nil {
		found, manifest.packaged = true, true
		for _, m := range pythonSetupPyEntry.FindAllStringSubmatch(string(data), -1) {
			add(m[1], m[2], RootKindMain)
		}
	}
	return manifest, found
}

// pythonScriptSection returns the kind of the functions a manifest section
// names, "" for a section that names none.
func pythonScriptSection(header string) RootKind {
	header = strings.ReplaceAll(header, " ", "")
	switch header {
	case "[project.scripts]", "[project.gui-scripts]", "[tool.poetry.scripts]", "[options.entry_points]":
		return RootKindMain
	}
	if group := pythonEntryGroup.FindStringSubmatch(header); group != nil {
		return pythonGroupKind(group[1])
	}
	return ""
}

func pythonGroupKind(group string) RootKind {
	if group == "console_scripts" || group == "gui_scripts" {
		return RootKindMain
	}
	return RootKindFrameworkEntry
}
