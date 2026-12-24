// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"path"
	"path/filepath"
	"regexp"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// What an application's own layout says about its entry points: a router
// another module declares, a router passed in as a parameter, a class the
// framework instantiates, a file another file starts, and the functions a
// 'use server' directive exposes.

const (
	nodeArrayLiteral  = "array"
	nodeShorthandName = "shorthand_property_identifier"
	// nodeHandlerDepth bounds how deep an argument is searched for handlers:
	// server.route([{ options: { handler } }]).
	nodeHandlerDepth = 5
	// nodeActionRule is the rule of a function a 'use server' directive makes
	// callable from the browser. It is a React directive, not a name of a
	// package, so no catalog file declares it.
	nodeActionRule      = "react/use-server"
	nodeActionFramework = "react"
	lambdaRuleCDK       = "aws-lambda/cdk"
)

// nodeEntryFile is one file as the entry-point rules read it.
type nodeEntryFile struct {
	root       *sitter.Node
	src        []byte
	filePath   string
	pkgPath    string
	modulePath string
	bindings   nodeBindings
	// project holds the names imported from a module of the scanned tree.
	project map[string]bool
}

// registration returns the mark of the handlers a call registers, and, when
// the receiver is a value of another module, the reference that
// resolveReceiverRefs settles once that module is parsed.
func (f *nodeEntryFile) registration(call *sitter.Node) (EntryMark, receiverRef, bool) {
	if entry, ok := nodeRouteRegistration(call, f.src, f.bindings); ok {
		return catalogEntryMark(&entry), receiverRef{}, true
	}
	function := call.ChildByFieldName("function")
	args := call.ChildByFieldName(nodeArgumentsNode)
	if function == nil || function.Type() != nodeMemberExpression || args == nil || args.NamedChildCount() == 0 {
		return EntryMark{}, receiverRef{}, false
	}
	method := nodeCalledProperty(call, f.src)
	if !entryCatalog().Named(entryLanguageNode, entrypoints.ShapeRegistrationCall, method) {
		return EntryMark{}, receiverRef{}, false
	}
	object := function.ChildByFieldName("object")
	if value, ok := f.projectValue(object, 0); ok {
		return EntryMark{}, receiverRef{
			Value: value, Language: entryLanguageNode, Shape: entrypoints.ShapeRegistrationCall,
			Name: method, HasPath: nodeRegistersPath(args, object, f.src),
		}, true
	}
	if entry, ok := f.injectedRegistration(object, args, method); ok {
		return catalogEntryMark(&entry), receiverRef{}, true
	}
	return EntryMark{}, receiverRef{}, false
}

// nodeRouterNames are the names an application gives the router it passes to
// the function that adds the routes.
var nodeRouterNames = map[string]bool{"app": true, "router": true, "server": true, "fastify": true, "api": true}

// injectedRegistration matches a registration on an untyped parameter:
// module.exports = (app) => { app.get('/users', list) }. Nothing in the file
// says what app is, so the call must read like a route, a path that starts
// with a slash, and the nearest package.json must declare the framework. A
// registration without a path (app.use(fn)) also needs a parameter with a
// router's name.
func (f *nodeEntryFile) injectedRegistration(object, args *sitter.Node, method string) (entrypoints.Entry, bool) {
	name, ok := f.untypedParameter(object)
	if !ok {
		return entrypoints.Entry{}, false
	}
	manifest := nearestNodeManifest(filepath.Dir(f.filePath))
	if manifest == nil {
		return entrypoints.Entry{}, false
	}
	route, literal := nodeLiteralString(args, f.src)
	isRoute := (literal && strings.HasPrefix(route, "/")) || (nodeRouterNames[name] && nodeRegistersPath(args, object, f.src))
	entries := entryCatalog().Entries(entryLanguageNode, entrypoints.ShapeRegistrationCall)
	for i := range entries {
		entry := &entries[i]
		if !entry.HasName(method) || !manifest.declaresAny(entry.From) {
			continue
		}
		if isRoute || (entry.Path == entrypoints.PathOptional && nodeRouterNames[name]) {
			return *entry, true
		}
	}
	return entrypoints.Entry{}, false
}

// untypedParameter returns the name at the root of a receiver, app in
// app.route('/x').get, when it is a parameter with no type.
func (f *nodeEntryFile) untypedParameter(expr *sitter.Node) (string, bool) {
	for expr != nil && expr.Type() != goNodeIdentifier {
		switch expr.Type() {
		case nodeCallExpression:
			expr = expr.ChildByFieldName("function")
		case nodeMemberExpression:
			expr = expr.ChildByFieldName("object")
		default:
			return "", false
		}
	}
	if expr == nil {
		return "", false
	}
	name := expr.Content(f.src)
	for scope := expr.Parent(); scope != nil; scope = scope.Parent() {
		if value, found := nodeScopeDeclaration(scope, name, f.src); found {
			return name, value == nil && isNodeNestedScope(scope.Type())
		}
	}
	return "", false
}

// projectValue names the value of another module an expression comes from:
// app for import { app } from './app', the default export for
// const router = require('./router'), app for server.app where server is a
// module, and createApp for createApp().
func (f *nodeEntryFile) projectValue(expr *sitter.Node, depth int) (valueRef, bool) {
	if expr == nil || depth > nodeOriginDepth {
		return valueRef{}, false
	}
	switch expr.Type() {
	case goNodeIdentifier, "type_identifier":
		name := expr.Content(f.src)
		for scope := expr.Parent(); scope != nil; scope = scope.Parent() {
			if value, found := nodeScopeDeclaration(scope, name, f.src); found {
				if module, ok := nodeRequiredBy(value, f.src); ok && f.project[name] && module != "" {
					break
				}
				return f.projectValue(value, depth+1)
			}
		}
		if !f.project[name] {
			return valueRef{}, false
		}
		binding := f.bindings[name]
		if binding.member == "" {
			return valueRef{Module: binding.module, Name: nodeDefaultKeyword}, true
		}
		return valueRef{Module: binding.module, Name: binding.member}, true
	case nodeMemberExpression:
		object, property := expr.ChildByFieldName("object"), expr.ChildByFieldName("property")
		value, ok := f.projectValue(object, depth+1)
		if ok && property != nil && object.Type() == goNodeIdentifier && value.Name == nodeDefaultKeyword {
			value.Name = property.Content(f.src)
		}
		return value, ok
	case nodeCallExpression:
		return f.projectValue(expr.ChildByFieldName("function"), depth+1)
	case nodeNewExpression:
		return f.projectValue(expr.ChildByFieldName("constructor"), depth+1)
	}
	if nodeValueWrappers[expr.Type()] && expr.NamedChildCount() > 0 {
		return f.projectValue(expr.NamedChild(0), depth+1)
	}
	return valueRef{}, false
}

func nodeRequiredBy(value *sitter.Node, src []byte) (string, bool) {
	if value == nil || value.Type() != nodeCallExpression {
		return "", false
	}
	return nodeRequiredModule(value, src)
}

// exportedValues returns where the values the module exports come from, for
// the modules that import them: { app: express } for
// export const app = express().
func (f *nodeEntryFile) exportedValues() map[valueRef]valueOrigin {
	out := make(map[valueRef]valueOrigin)
	add := func(name string, value *sitter.Node) {
		if value == nil {
			return
		}
		if fn := nodeReturnedValue(value); fn != nil {
			value = fn
		}
		if ref, ok := f.projectValue(value, 0); ok {
			out[valueRef{Module: f.modulePath, Name: name}] = valueOrigin{Ref: ref}
		} else if origin := nodeOrigin(value, f.src, f.bindings, 0); origin != "" {
			out[valueRef{Module: f.modulePath, Name: name}] = valueOrigin{Package: origin}
		}
	}
	for i := 0; i < int(f.root.NamedChildCount()); i++ {
		stmt := f.root.NamedChild(i)
		switch {
		case stmt.Type() == "export_statement":
			f.exportStatementValues(stmt, out, add)
		case stmt.Type() == nodeExpressionStatement && stmt.NamedChildCount() > 0 && stmt.NamedChild(0).Type() == nodeAssignmentExpression:
			f.commonJSValues(stmt.NamedChild(0), add)
		}
	}
	return out
}

func (f *nodeEntryFile) exportStatementValues(stmt *sitter.Node, out map[valueRef]valueOrigin, add func(string, *sitter.Node)) {
	if value := stmt.ChildByFieldName("value"); value != nil {
		add(nodeDefaultKeyword, value)
	}
	if decl := stmt.ChildByFieldName("declaration"); decl != nil {
		if name := decl.ChildByFieldName("name"); name != nil {
			add(name.Content(f.src), decl)
			if nodeHasChild(stmt, nodeDefaultKeyword) {
				add(nodeDefaultKeyword, decl)
			}
		}
		for i := 0; i < int(decl.NamedChildCount()); i++ {
			if declarator := decl.NamedChild(i); declarator.Type() == nodeVariableDeclarator {
				add(declarator.ChildByFieldName("name").Content(f.src), declarator.ChildByFieldName("value"))
			}
		}
	}
	module, reExported := "", false
	if source := stmt.ChildByFieldName("source"); source != nil {
		module, reExported = resolveNodeRelativeModule(f.filePath, f.pkgPath, unquoteNodeString(source.Content(f.src)))
		if !reExported {
			return
		}
	}
	for i := 0; i < int(stmt.NamedChildCount()); i++ {
		clause := stmt.NamedChild(i)
		if clause.Type() != "export_clause" {
			continue
		}
		for j := 0; j < int(clause.NamedChildCount()); j++ {
			name := clause.NamedChild(j).ChildByFieldName("name")
			if name == nil {
				continue
			}
			exported := name
			if alias := clause.NamedChild(j).ChildByFieldName("alias"); alias != nil {
				exported = alias
			}
			if reExported {
				out[valueRef{Module: f.modulePath, Name: exported.Content(f.src)}] = valueOrigin{Ref: valueRef{Module: module, Name: name.Content(f.src)}}
				continue
			}
			add(exported.Content(f.src), name)
		}
	}
}

func (f *nodeEntryFile) commonJSValues(assign *sitter.Node, add func(string, *sitter.Node)) {
	left, right := assign.ChildByFieldName("left"), assign.ChildByFieldName("right")
	if left == nil || right == nil {
		return
	}
	target := left.Content(f.src)
	switch {
	case target == nodeModuleExportsTarget && right.Type() == nodeObjectLiteral:
		for i := 0; i < int(right.NamedChildCount()); i++ {
			member := right.NamedChild(i)
			if key := member.ChildByFieldName("key"); member.Type() == nodePair && key != nil {
				add(unquoteNodeString(key.Content(f.src)), member.ChildByFieldName("value"))
			} else if member.Type() == nodeShorthandName {
				if value := f.moduleValue(member.Content(f.src)); value != nil {
					add(member.Content(f.src), value)
				}
			}
		}
	case target == nodeModuleExportsTarget:
		add(nodeDefaultKeyword, right)
	case strings.HasPrefix(target, "exports.") || strings.HasPrefix(target, nodeModuleExportsTarget+"."):
		add(target[strings.LastIndex(target, ".")+1:], right)
	}
}

// moduleValue returns the initializer of a module-level variable, or the
// module-level function of that name.
func (f *nodeEntryFile) moduleValue(name string) *sitter.Node {
	for i := 0; i < int(f.root.NamedChildCount()); i++ {
		stmt := f.root.NamedChild(i)
		if stmt.Type() == "export_statement" {
			stmt = stmt.ChildByFieldName("declaration")
		}
		if value, found := nodeDeclaratorValue(stmt, name, f.src); found {
			return value
		}
		if stmt == nil || stmt.Type() != nodeFunctionDeclaration {
			continue
		}
		if declared := stmt.ChildByFieldName("name"); declared != nil && declared.Content(f.src) == name {
			return stmt
		}
	}
	return nil
}

// nodeReturnedValue returns what a function ends by returning, app for
// function createApp() { const app = express(); return app }, nil for
// anything else.
func nodeReturnedValue(fn *sitter.Node) *sitter.Node {
	switch fn.Type() {
	case nodeFunctionDeclaration, nodeFunctionExpression, nodeArrowFunction:
	default:
		return nil
	}
	body := fn.ChildByFieldName("body")
	if body == nil || body.Type() != nodeStatementBlock {
		return body
	}
	for i := int(body.NamedChildCount()) - 1; i >= 0; i-- {
		if stmt := body.NamedChild(i); stmt.Type() == "return_statement" && stmt.NamedChildCount() > 0 {
			return stmt.NamedChild(0)
		}
	}
	return nil
}

func nodeHasChild(node *sitter.Node, kind string) bool {
	for i := 0; i < int(node.ChildCount()); i++ {
		if node.Child(i).Type() == kind {
			return true
		}
	}
	return false
}

// handlers returns the functions an argument hands over: a function or its
// name, the elements of an array, the function-valued properties of an
// object at any depth ({ method, url, handler }, a resolver map), and the
// functions a wrapper call or a constructed object takes (asyncHandler(fn),
// new LocalStrategy(verify)).
func (f *nodeEntryFile) handlers(arg *sitter.Node, depth int) []FunctionID {
	if arg == nil || depth > nodeHandlerDepth {
		return nil
	}
	switch arg.Type() {
	case nodeArrayLiteral:
		var out []FunctionID
		for i := 0; i < int(arg.NamedChildCount()); i++ {
			out = append(out, f.handlers(arg.NamedChild(i), depth+1)...)
		}
		return out
	case nodeObjectLiteral:
		return f.objectHandlers(arg, depth)
	case goNodeIdentifier:
		if value := f.moduleValue(arg.Content(f.src)); value != nil && (value.Type() == nodeObjectLiteral || value.Type() == nodeArrayLiteral) {
			return f.handlers(value, depth+1)
		}
	case nodeCallExpression, nodeNewExpression:
		var out []FunctionID
		if inner := arg.ChildByFieldName(nodeArgumentsNode); inner != nil {
			for i := 0; i < int(inner.NamedChildCount()); i++ {
				if id, ok := nodeFunctionReference(inner.NamedChild(i), f.src, f.modulePath, f.bindings); ok {
					out = append(out, id)
				}
			}
		}
		return out
	}
	if nodeValueWrappers[arg.Type()] && arg.NamedChildCount() > 0 {
		return f.handlers(arg.NamedChild(0), depth+1)
	}
	if id, ok := nodeFunctionReference(arg, f.src, f.modulePath, f.bindings); ok {
		return []FunctionID{id}
	}
	return nil
}

// objectHandlers returns the functions the properties of an object hold, by
// the names extractObjectMethods declares them under.
func (f *nodeEntryFile) objectHandlers(object *sitter.Node, depth int) []FunctionID {
	var out []FunctionID
	for i := 0; i < int(object.NamedChildCount()); i++ {
		member := object.NamedChild(i)
		switch member.Type() {
		case nodeMethodDefinition:
			if name := member.ChildByFieldName("name"); name != nil {
				out = append(out, FunctionID{Package: f.modulePath, Name: unquoteNodeString(name.Content(f.src))})
			}
		case nodeShorthandName:
			name := member.Content(f.src)
			if value := f.moduleValue(name); value != nil && value.Type() == nodeObjectLiteral {
				out = append(out, f.objectHandlers(value, depth+1)...)
			} else {
				out = append(out, nodeNamedReference(name, f.modulePath, f.bindings, nil))
			}
		case nodePair:
			key, value := member.ChildByFieldName("key"), member.ChildByFieldName("value")
			if key != nil && nodeAssignedFunction(value) != nil {
				out = append(out, FunctionID{Package: f.modulePath, Name: unquoteNodeString(key.Content(f.src))})
			} else {
				out = append(out, f.handlers(value, depth+1)...)
			}
		}
	}
	return out
}

// exportedObjects returns the functions of the objects a module exports, by
// "<export>.<property>": default.fetch for export default { fetch() {} }, and
// actions.login for export const actions = { login: async () => {} }.
func (f *nodeEntryFile) exportedObjects() map[string]FunctionID {
	out := make(map[string]FunctionID)
	add := func(name string, value *sitter.Node) {
		for value != nil && nodeValueWrappers[value.Type()] && value.NamedChildCount() > 0 {
			value = value.NamedChild(0)
		}
		if value != nil && value.Type() == goNodeIdentifier {
			value = f.moduleValue(value.Content(f.src))
		}
		if value == nil || value.Type() != nodeObjectLiteral {
			return
		}
		for i := 0; i < int(value.NamedChildCount()); i++ {
			member := value.NamedChild(i)
			switch key := member.ChildByFieldName("key"); {
			case member.Type() == nodeMethodDefinition:
				method := unquoteNodeString(member.ChildByFieldName("name").Content(f.src))
				out[name+"."+method] = FunctionID{Package: f.modulePath, Name: method}
			case member.Type() == nodeShorthandName:
				out[name+"."+member.Content(f.src)] = nodeNamedReference(member.Content(f.src), f.modulePath, f.bindings, nil)
			case member.Type() == nodePair && key != nil:
				property := unquoteNodeString(key.Content(f.src))
				if ids := f.handlers(member.ChildByFieldName("value"), nodeHandlerDepth-1); nodeAssignedFunction(member.ChildByFieldName("value")) != nil {
					out[name+"."+property] = FunctionID{Package: f.modulePath, Name: property}
				} else if len(ids) > 0 {
					out[name+"."+property] = ids[0]
				}
			}
		}
	}
	for i := 0; i < int(f.root.NamedChildCount()); i++ {
		stmt := f.root.NamedChild(i)
		if stmt.Type() != "export_statement" {
			continue
		}
		add(nodeDefaultKeyword, stmt.ChildByFieldName("value"))
		if decl := stmt.ChildByFieldName("declaration"); decl != nil {
			for j := 0; j < int(decl.NamedChildCount()); j++ {
				if declarator := decl.NamedChild(j); declarator.Type() == nodeVariableDeclarator {
					add(declarator.ChildByFieldName("name").Content(f.src), declarator.ChildByFieldName("value"))
				}
			}
		}
	}
	return out
}

// serverActions returns the functions a 'use server' directive exposes to
// the browser: every export of a file that starts with it, and each function
// whose body does.
func (f *nodeEntryFile) serverActions(exports map[string]FunctionID) []EntryRef {
	mark := EntryMark{Kind: RootKindFrameworkEntry, Rule: nodeActionRule, Framework: nodeActionFramework}
	var out []EntryRef
	if nodeUsesServer(f.root, f.src) {
		for _, id := range exports {
			out = append(out, EntryRef{Function: id, Mark: mark})
		}
	}
	if !strings.Contains(string(f.src), "use server") {
		return nil
	}
	var walk func(node *sitter.Node)
	walk = func(node *sitter.Node) {
		if body := node.ChildByFieldName("body"); isNodeNestedScope(node.Type()) && body != nil && nodeUsesServer(body, f.src) {
			if name := nodeFunctionName(node, f.src); name != "" {
				out = append(out, EntryRef{Function: FunctionID{Package: f.modulePath, Name: name}, Mark: mark})
			}
		}
		for i := 0; i < int(node.NamedChildCount()); i++ {
			walk(node.NamedChild(i))
		}
	}
	walk(f.root)
	return out
}

// nodeFunctionName is the name a function is declared under: its own, the
// variable or property that holds it, or where it starts.
func nodeFunctionName(fn *sitter.Node, src []byte) string {
	if name := fn.ChildByFieldName("name"); name != nil {
		return name.Content(src)
	}
	if parent := fn.Parent(); parent != nil {
		switch parent.Type() {
		case nodeVariableDeclarator:
			return parent.ChildByFieldName("name").Content(src)
		case nodePair:
			return unquoteNodeString(parent.ChildByFieldName("key").Content(src))
		}
	}
	return nodeAnonymousName(fn)
}

// nodeUsesServer reports whether a file or a function body starts with the
// 'use server' directive.
func nodeUsesServer(block *sitter.Node, src []byte) bool {
	for i := 0; i < int(block.NamedChildCount()); i++ {
		stmt := block.NamedChild(i)
		switch {
		case stmt.Type() == "comment":
			continue
		case stmt.Type() != nodeExpressionStatement || stmt.NamedChildCount() == 0 || stmt.NamedChild(0).Type() != nodeStringNode:
			return false
		case unquoteNodeString(stmt.NamedChild(0).Content(src)) == "use server":
			return true
		}
	}
	return false
}

// supertypeEntries returns the methods of a class that its framework calls
// because of what the class extends or implements: the canActivate of a
// NestJS CanActivate guard, the render of a React component.
func (f *nodeEntryFile) supertypeEntries(class *sitter.Node, classes map[string]*sitter.Node) []EntryRef {
	name, body := class.ChildByFieldName("name"), class.ChildByFieldName("body")
	if name == nil || body == nil {
		return nil
	}
	var supertypes [][2]string
	seen := map[string]bool{}
	for next := class; next != nil; {
		types, local := f.heritage(next)
		supertypes = append(supertypes, types...)
		if next = classes[local]; next == nil || seen[local] {
			break
		}
		seen[local] = true
	}
	if len(supertypes) == 0 {
		return nil
	}
	catalog := entryCatalog()
	var out []EntryRef
	for i := 0; i < int(body.NamedChildCount()); i++ {
		member := body.NamedChild(i)
		method := member.ChildByFieldName("name")
		if member.Type() != nodeMethodDefinition || method == nil {
			continue
		}
		for _, supertype := range supertypes {
			if entry, ok := catalog.Match(entryLanguageNode, entrypoints.ShapeSupertype, supertype[0], supertype[1], method.Content(f.src)); ok {
				out = append(out, EntryRef{
					Function: FunctionID{Package: f.modulePath, Type: name.Content(f.src), Name: method.Content(f.src)},
					Mark:     catalogEntryMark(&entry),
				})
				break
			}
		}
	}
	return out
}

// heritage returns the package and name of each type a class extends or
// implements, and the name of the base when the file itself declares it.
func (f *nodeEntryFile) heritage(class *sitter.Node) (types [][2]string, local string) {
	var add func(node *sitter.Node)
	add = func(node *sitter.Node) {
		switch node.Type() {
		case nodeClassHeritage, "extends_clause", "implements_clause":
			for i := 0; i < int(node.NamedChildCount()); i++ {
				add(node.NamedChild(i))
			}
		case goNodeIdentifier, "type_identifier":
			name := node.Content(f.src)
			binding := f.bindings[name]
			if binding.module == "" {
				if node.Parent().Type() != "implements_clause" {
					local = name
				}
				return
			}
			if binding.member != "" && binding.member != nodeDefaultKeyword {
				name = binding.member[strings.LastIndex(binding.member, ".")+1:]
			}
			types = append(types, [2]string{binding.module, name})
		case nodeMemberExpression, "nested_type_identifier":
			property := node.NamedChild(int(node.NamedChildCount()) - 1)
			if origin := nodeOrigin(node, f.src, f.bindings, 0); origin != "" && property != nil {
				types = append(types, [2]string{origin, property.Content(f.src)})
			}
		case "generic_type":
			add(node.NamedChild(0))
		case nodeCallExpression:
			// extends PassportStrategy(Strategy)
			if function := node.ChildByFieldName("function"); function != nil {
				add(function)
			}
		}
	}
	for i := 0; i < int(class.NamedChildCount()); i++ {
		if child := class.NamedChild(i); child.Type() == nodeClassHeritage {
			add(child)
		}
	}
	return types, local
}

// startedFiles returns the files a call or a constructor starts by path: a
// worker thread, a forked child process, and the handler a CDK function
// deploys.
func (f *nodeEntryFile) startedFiles(node *sitter.Node) []EntryRef {
	args := node.ChildByFieldName(nodeArgumentsNode)
	if args == nil || args.NamedChildCount() == 0 {
		return nil
	}
	pkg, name, _ := nodeCallee(node, f.src, f.bindings)
	switch {
	case name == "fork" && (pkg == "child_process" || pkg == "node:child_process"),
		name == "Worker" && node.Type() == nodeNewExpression && (pkg == "worker_threads" || pkg == "node:worker_threads" || pkg == ""):
		target, ok := f.pathArgument(args.NamedChild(0))
		if !ok {
			return nil
		}
		module, ok := resolveNodeRelativeModule(f.filePath, f.pkgPath, target)
		if !ok {
			return nil
		}
		return []EntryRef{{Function: FunctionID{Package: module, Name: moduleInitMethodName}, Mark: EntryMark{Kind: RootKindMain}}}
	case node.Type() == nodeNewExpression && strings.HasPrefix(pkg, "aws-cdk-lib") && strings.HasSuffix(name, "Function"):
		return f.cdkHandler(args)
	}
	return nil
}

// cdkHandler returns the function a CDK construct deploys to Lambda:
// new NodejsFunction(this, 'F', { entry: 'lambda/orders.ts', handler: 'process' })
// or new Function(this, 'F', { code: Code.fromAsset('lambda'), handler: 'orders.process' }).
func (f *nodeEntryFile) cdkHandler(args *sitter.Node) []EntryRef {
	props := args.NamedChild(int(args.NamedChildCount()) - 1)
	if props.Type() != nodeObjectLiteral {
		return nil
	}
	fields := map[string]*sitter.Node{}
	for i := 0; i < int(props.NamedChildCount()); i++ {
		if key := props.NamedChild(i).ChildByFieldName("key"); key != nil {
			fields[unquoteNodeString(key.Content(f.src))] = props.NamedChild(i).ChildByFieldName("value")
		}
	}
	handler := "handler"
	if value := fields["handler"]; value != nil {
		if value.Type() != nodeStringNode {
			return nil
		}
		handler = unquoteNodeString(value.Content(f.src))
	}
	var target string
	ok := false
	if entry := fields["entry"]; entry != nil {
		target, ok = f.projectPath(entry)
	} else if code := fields["code"]; code != nil && code.Type() == nodeCallExpression && nodeCalledProperty(code, f.src) == "fromAsset" {
		module, function, dotted := strings.Cut(handler, ".")
		if inner := code.ChildByFieldName(nodeArgumentsNode); dotted && inner != nil && inner.NamedChildCount() > 0 {
			if target, ok = f.projectPath(inner.NamedChild(0)); ok {
				target, handler = "./"+path.Join(target, module), function
			}
		}
	}
	if !ok {
		return nil
	}
	module, ok := resolveNodeRelativeModule(f.filePath, f.pkgPath, target)
	if !ok {
		return nil
	}
	mark := EntryMark{Kind: RootKindFrameworkEntry, Rule: lambdaRuleCDK, Framework: lambdaFramework}
	return []EntryRef{
		{Function: FunctionID{Package: module, Name: handler}, Mark: mark},
		{Function: FunctionID{Package: module, Name: moduleInitMethodName}, Mark: mark},
	}
}

// projectPath reads a path a CDK construct takes: a literal, relative to the
// project (where cdk runs), or path.join(__dirname, ...), relative to the
// file. It returns the path relative to the file.
func (f *nodeEntryFile) projectPath(value *sitter.Node) (string, bool) {
	if value.Type() == nodeStringNode {
		manifest := nearestNodeManifest(filepath.Dir(f.filePath))
		if manifest == nil {
			return "", false
		}
		target := filepath.Join(manifest.dir, filepath.FromSlash(unquoteNodeString(value.Content(f.src))))
		rel, err := filepath.Rel(filepath.Dir(f.filePath), target)
		if err != nil {
			return "", false
		}
		return nodeRelativeSpecifier(filepath.ToSlash(rel)), true
	}
	return f.pathArgument(value)
}

// pathArgument reads the path of a file as a call spells it, relative to the
// calling file: './w.js', new URL('./w.js', import.meta.url), and
// path.join(__dirname, 'w.js') or path.resolve(...).
func (f *nodeEntryFile) pathArgument(value *sitter.Node) (string, bool) {
	args := value.ChildByFieldName(nodeArgumentsNode)
	switch {
	case value.Type() == nodeStringNode:
		return nodeRelativeSpecifier(unquoteNodeString(value.Content(f.src))), true
	case args == nil || args.NamedChildCount() == 0:
		return "", false
	case value.Type() == nodeNewExpression:
		if first := args.NamedChild(0); first.Type() == nodeStringNode {
			return nodeRelativeSpecifier(unquoteNodeString(first.Content(f.src))), true
		}
		return "", false
	}
	if method := nodeCalledProperty(value, f.src); method != "join" && method != "resolve" {
		return "", false
	}
	if args.NamedChild(0).Content(f.src) != "__dirname" {
		return "", false
	}
	var parts []string
	for i := 1; i < int(args.NamedChildCount()); i++ {
		if args.NamedChild(i).Type() != nodeStringNode {
			return "", false
		}
		parts = append(parts, unquoteNodeString(args.NamedChild(i).Content(f.src)))
	}
	return nodeRelativeSpecifier(path.Join(parts...)), true
}

func nodeRelativeSpecifier(target string) string {
	if isNodeRelativeSpecifier(target) {
		return target
	}
	return "./" + target
}

// nodeClasses maps the classes a file declares to their declarations.
func nodeClasses(root *sitter.Node, src []byte) map[string]*sitter.Node {
	out := make(map[string]*sitter.Node)
	var walk func(node *sitter.Node)
	walk = func(node *sitter.Node) {
		switch node.Type() {
		case javaNodeClassDeclaration, nodeAbstractClassDeclaration, nodeClassExpression:
			if name := node.ChildByFieldName("name"); name != nil {
				out[name.Content(src)] = node
			}
		}
		for i := 0; i < int(node.NamedChildCount()); i++ {
			walk(node.NamedChild(i))
		}
	}
	walk(root)
	return out
}

var (
	nodeMainName     = regexp.MustCompile(`\bmain\b`)
	nodeExportedMain = regexp.MustCompile(`export\s+(default\s+)?(async\s+)?(function|const|let|var)\s*\*?\s*main\b`)
)

// dropUnusedMain keeps a function called main from being the program's entry
// point when its own file never mentions it again. JavaScript has no main:
// one runs because the module calls it or exports it.
func (f *nodeEntryFile) dropUnusedMain(functions []FunctionDecl) {
	for i := range functions {
		if decl := &functions[i]; decl.ID.Name == "main" && decl.ID.Type == "" && len(nodeMainName.FindAllIndex(f.src, 2)) < 2 {
			decl.notProgram = !nodeExportedMain.Match(f.src)
		}
	}
}
