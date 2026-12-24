// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"regexp"
	"slices"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// Entry points of Go code: what the runtime, net/http, a router, gRPC or
// cobra calls. The frameworks and the names they declare are the catalog's
// (entrypoints/go); this file recognizes the shapes: a registration call on a
// value from the framework's package, a handler field of a framework struct
// literal, an embedded framework type, a method with a framework interface's
// signature. init functions and package variable initializers are Go
// semantics and stay here.

const (
	goNodeInterpretedString = "interpreted_string_literal"
	goNodeStructType        = "struct_type"
	goNodeQualifiedType     = "qualified_type"
	goNodeMethodDecl        = "method_declaration"
	goNodeFunctionDecl      = "function_declaration"
	goNodeTypeDeclaration   = "type_declaration"
	goNodeVarDeclaration    = "var_declaration"
	goNodeLiteralValue      = "literal_value"
	goNodePackageIdentifier = "package_identifier"
	// goOriginDepth bounds how many declarations goEntryScope.origin follows.
	goOriginDepth = 8
)

// goOrigin is where a Go value comes from: an imported package (pkg), or a
// type the file declares (localType).
type goOrigin struct {
	pkg, localType string
	// typeName is the name a package-qualified type gives (Command for
	// cobra.Command), set only when the value's type is written that way.
	typeName string
}

// goEntryScope resolves the values of one file to their packages, through
// its imports and the declarations in scope.
type goEntryScope struct {
	analysis *FileAnalysis
	src      []byte
	// fields maps a struct type the file declares to its fields' types.
	fields map[string]map[string]*sitter.Node
	// packageVars maps a package-level variable the file declares to its
	// value, or its type when it has no value.
	packageVars map[string]*sitter.Node
	// packagePath is the import path of the file's package.
	packagePath string
	// bodies indexes, per function, literal or method node, the names its
	// body binds, built by one walk the first time a name is looked up in it.
	// Walking the body once per lookup instead is quadratic in its size.
	bodies map[goScopeNode]*goBodyIndex
}

// goScopeNode identifies one function, literal or method node of the file.
type goScopeNode struct {
	start, end uint32
	kind       string
}

// goBodyIndex holds what bodyDeclaration and otherBinding would find for each
// name in one function body: decls the first declaration in walk order, and
// bound the names a range clause or type switch binds.
type goBodyIndex struct {
	decls map[string]goLocalDecl
	bound map[string]bool
}

type goLocalDecl struct {
	node *sitter.Node
}

func (s *goEntryScope) bodyIndex(fn *sitter.Node) *goBodyIndex {
	key := goScopeNode{start: fn.StartByte(), end: fn.EndByte(), kind: fn.Type()}
	if index, ok := s.bodies[key]; ok {
		return index
	}
	index := &goBodyIndex{decls: make(map[string]goLocalDecl), bound: make(map[string]bool)}
	body := fn.ChildByFieldName("body")
	s.indexBodyDeclarations(body, index)
	s.indexOtherBindings(body, index)
	s.bodies[key] = index
	return index
}

// applyGoEntryRules marks the file's entry points: init functions and package
// variable initializers, which the runtime runs before main; methods with a
// catalog interface signature (ServeHTTP); and, as EntryRefs because they may
// be declared in another file of the package, registered handlers, handler
// fields and the methods of a type that embeds a catalog type.
func applyGoEntryRules(root *sitter.Node, src []byte, packagePath string, analysis *FileAnalysis) {
	scope := newGoEntryScope(root, src, analysis)
	scope.packagePath = packagePath
	scope.recordReturnedTypes(root)
	program := analysis.PackageName == "main" && !goFileIgnored(analysis.FilePath)
	for i := range analysis.Functions {
		decl := &analysis.Functions[i]
		decl.notProgram = !program
		switch {
		case decl.ID.Type == "" && (strings.HasPrefix(decl.ID.Name, "<init:") || strings.HasPrefix(decl.ID.Name, "<varinit:")):
			markEntry(decl, EntryMark{Kind: RootKindMain})
		case decl.ID.Type != "":
			if mark, ok := scope.interfaceMethodMark(decl); ok {
				markEntry(decl, mark)
			}
		}
	}
	scope.exportedToC(root)
	scope.registeredHandlers(root, packagePath)
	scope.callbackReferences(root, packagePath)
}

// exportedToC marks the functions a //export comment hands to C code: the
// entry points of a c-shared or c-archive library, and the callbacks C calls.
func (s *goEntryScope) exportedToC(root *sitter.Node) {
	if s.analysis.Imports["C"] == "" {
		return
	}
	for i := 0; i < int(root.NamedChildCount()); i++ {
		node := root.NamedChild(i)
		text, ok := strings.CutPrefix(node.Content(s.src), "//export ")
		if node.Type() != "comment" || !ok {
			continue
		}
		name, _, _ := strings.Cut(strings.TrimSpace(text), " ")
		for next := node.NextNamedSibling(); next != nil; next = next.NextNamedSibling() {
			if next.Type() == "comment" {
				continue
			}
			if decl := s.declAt(next); decl != nil && name != "" {
				markEntry(decl, EntryMark{Kind: RootKindFrameworkEntry})
			}
			break
		}
	}
}

// declAt is the declaration of a function or method node.
func (s *goEntryScope) declAt(node *sitter.Node) *FunctionDecl {
	if node.Type() != goNodeFunctionDecl && node.Type() != goNodeMethodDecl {
		return nil
	}
	line := int(node.StartPoint().Row) + 1
	for i := range s.analysis.Functions {
		if decl := &s.analysis.Functions[i]; decl.StartLine == line && decl.EndLine == int(node.EndPoint().Row)+1 {
			return decl
		}
	}
	return nil
}

func newGoEntryScope(root *sitter.Node, src []byte, analysis *FileAnalysis) *goEntryScope {
	s := &goEntryScope{
		analysis:    analysis,
		src:         src,
		fields:      make(map[string]map[string]*sitter.Node),
		packageVars: make(map[string]*sitter.Node),
		bodies:      make(map[goScopeNode]*goBodyIndex),
	}
	for i := 0; i < int(root.NamedChildCount()); i++ {
		decl := root.NamedChild(i)
		for j := 0; j < int(decl.NamedChildCount()); j++ {
			spec := decl.NamedChild(j)
			switch {
			case decl.Type() == goNodeTypeDeclaration && spec.Type() == goNodeTypeSpec:
				s.recordStructFields(spec)
			case decl.Type() == goNodeVarDeclaration && spec.Type() == goNodeVarSpec:
				s.recordVarSpec(spec, s.packageVars)
			}
		}
	}
	return s
}

func (s *goEntryScope) recordStructFields(spec *sitter.Node) {
	name := spec.ChildByFieldName("name")
	typ := spec.ChildByFieldName(goFieldType)
	if name == nil || typ == nil || typ.Type() != goNodeStructType || typ.NamedChildCount() == 0 {
		return
	}
	fields := make(map[string]*sitter.Node)
	list := typ.NamedChild(0)
	for i := 0; i < int(list.NamedChildCount()); i++ {
		field := list.NamedChild(i)
		fieldType := field.ChildByFieldName(goFieldType)
		if field.Type() != javaNodeFieldDeclaration || fieldType == nil {
			continue
		}
		for j := 0; j < int(field.NamedChildCount()); j++ {
			if id := field.NamedChild(j); id.Type() == goNodeFieldIdentifier {
				fields[id.Content(s.src)] = fieldType
			}
		}
	}
	s.fields[name.Content(s.src)] = fields
}

// recordVarSpec records each name a var spec declares with its value, or its
// type when it has no value.
func (s *goEntryScope) recordVarSpec(spec *sitter.Node, into map[string]*sitter.Node) {
	typ := spec.ChildByFieldName(goFieldType)
	values := spec.ChildByFieldName("value")
	index := 0
	for i := 0; i < int(spec.NamedChildCount()); i++ {
		id := spec.NamedChild(i)
		if id.Type() != goNodeIdentifier {
			continue
		}
		if value := goListElement(values, index); value != nil {
			into[id.Content(s.src)] = value
		} else if typ != nil {
			into[id.Content(s.src)] = typ
		}
		index++
	}
}

func goListElement(list *sitter.Node, index int) *sitter.Node {
	switch {
	case list == nil:
		return nil
	case list.Type() != goNodeExpressionList:
		if index == 0 {
			return list
		}
		return nil
	case index < int(list.NamedChildCount()):
		return list.NamedChild(index)
	}
	return nil
}

// origin returns where an expression's value comes from: http for
// http.NewServeMux(), chi for r where r := chi.NewRouter(), the local type
// api for signer where signer := &api{}.
func (s *goEntryScope) origin(expr *sitter.Node, depth int) goOrigin {
	if expr == nil || depth > goOriginDepth {
		return goOrigin{}
	}
	switch expr.Type() {
	case goNodeIdentifier:
		return s.identifierOrigin(expr, depth)
	case goNodeTypeIdentifier:
		return goOrigin{localType: expr.Content(s.src)}
	case goNodeSelectorExpression, goNodeQualifiedType:
		return s.selectorOrigin(expr, depth)
	case goNodeCallExpression:
		return s.callOrigin(expr.ChildByFieldName(goFieldFunction), depth)
	case goNodeCompositeLiteral, goNodeGenericType, goNodeTypeAssertion:
		// `T{...}`, `G[T]`, and `x.(T)`: the type the expression states.
		return s.origin(expr.ChildByFieldName(goFieldType), depth+1)
	case goNodeUnaryExpression:
		return s.origin(expr.ChildByFieldName("operand"), depth+1)
	case goNodePointerType, goNodeParenExpr:
		if expr.NamedChildCount() > 0 {
			return s.origin(expr.NamedChild(0), depth+1)
		}
	}
	return goOrigin{}
}

// goConstructedTypes names the type a framework's constructor returns, for
// the frameworks with handler fields that are set on the value it returns
// (`e := echo.New(); e.HTTPErrorHandler = f`).
var goConstructedTypes = map[string]string{
	"github.com/labstack/echo.New":            "Echo",
	"github.com/julienschmidt/httprouter.New": "Router",
	"github.com/gorilla/mux.NewRouter":        "Router",
	"github.com/fasthttp/router.New":          "Router",
}

var goVersionedPath = regexp.MustCompile(`/v[0-9]+$`)

// callOrigin is where the value a call returns comes from: the package of the
// function, with the type goConstructedTypes says it returns.
func (s *goEntryScope) callOrigin(function *sitter.Node, depth int) goOrigin {
	origin := s.origin(function, depth+1)
	if origin.pkg == "" || origin.typeName != "" || function.Type() != goNodeSelectorExpression {
		return origin
	}
	if field := function.ChildByFieldName(goFieldField); field != nil {
		origin.typeName = goConstructedTypes[goVersionedPath.ReplaceAllString(origin.pkg, "")+"."+field.Content(s.src)]
	}
	return origin
}

// identifierOrigin resolves a name to its declaration in the enclosing
// functions, else a package variable, else an import.
func (s *goEntryScope) identifierOrigin(id *sitter.Node, depth int) goOrigin {
	name := id.Content(s.src)
	for scope := id.Parent(); scope != nil; scope = scope.Parent() {
		switch scope.Type() {
		case goNodeFunctionDecl, goNodeMethodDecl, goNodeFuncLiteral:
			if declared, ok := s.localDeclaration(scope, name); ok {
				return s.origin(declared, depth+1)
			}
		}
	}
	if declared, ok := s.packageVars[name]; ok {
		return s.origin(declared, depth+1)
	}
	return goOrigin{pkg: s.analysis.Imports[name]}
}

// selectorOrigin resolves pkg.Name to the imported package, and x.field to
// the type of the field of x's type, or x's package for a value from one.
func (s *goEntryScope) selectorOrigin(expr *sitter.Node, depth int) goOrigin {
	operand := expr.ChildByFieldName(goFieldOperand)
	field := expr.ChildByFieldName(goFieldField)
	if expr.Type() == goNodeQualifiedType {
		operand, field = expr.ChildByFieldName("package"), expr.ChildByFieldName("name")
	}
	if operand == nil || field == nil {
		return goOrigin{}
	}
	if operand.Type() == goNodeIdentifier || operand.Type() == goNodePackageIdentifier {
		if pkg, ok := s.analysis.Imports[operand.Content(s.src)]; ok && !s.shadowed(operand) {
			if expr.Type() == goNodeQualifiedType {
				return goOrigin{pkg: pkg, typeName: field.Content(s.src)}
			}
			return goOrigin{pkg: pkg}
		}
	}
	owner := s.origin(operand, depth+1)
	if owner.localType != "" {
		return s.origin(s.fields[owner.localType][field.Content(s.src)], depth+1)
	}
	return goOrigin{pkg: owner.pkg}
}

// shadowed reports whether a name that an import binds is declared in an
// enclosing function.
func (s *goEntryScope) shadowed(id *sitter.Node) bool {
	for scope := id.Parent(); scope != nil; scope = scope.Parent() {
		switch scope.Type() {
		case goNodeFunctionDecl, goNodeMethodDecl, goNodeFuncLiteral:
			name := id.Content(s.src)
			if _, ok := s.localDeclaration(scope, name); ok || s.otherBinding(scope, name) {
				return true
			}
		}
	}
	return false
}

// otherBinding reports whether a function binds name some way localDeclaration
// has no value or type for: a named result, a range clause variable, or a type
// switch binding. The name is then not the package-level one it spells.
func (s *goEntryScope) otherBinding(fn *sitter.Node, name string) bool {
	if _, ok := s.parameterType(fn.ChildByFieldName("result"), name); ok {
		return true
	}
	return s.bodyIndex(fn).bound[name]
}

// indexOtherBindings records the names the range clauses and type switches
// of a body bind, outside the function literals it holds.
func (s *goEntryScope) indexOtherBindings(node *sitter.Node, index *goBodyIndex) {
	if node == nil {
		return
	}
	var list *sitter.Node
	switch node.Type() {
	case goNodeFuncLiteral:
		return
	case "range_clause":
		list = node.ChildByFieldName(goFieldLeft)
	case "type_switch_statement":
		list = node.ChildByFieldName("alias")
	}
	for i := 0; list != nil && i < int(list.NamedChildCount()); i++ {
		index.bound[list.NamedChild(i).Content(s.src)] = true
	}
	for i := 0; i < int(node.NamedChildCount()); i++ {
		s.indexOtherBindings(node.NamedChild(i), index)
	}
}

// localDeclaration finds name among a function's receiver, parameters and
// variables, and returns its value or type.
func (s *goEntryScope) localDeclaration(fn *sitter.Node, name string) (*sitter.Node, bool) {
	for _, field := range []string{"receiver", "parameters"} {
		if typ, ok := s.parameterType(fn.ChildByFieldName(field), name); ok {
			return typ, true
		}
	}
	decl, ok := s.bodyIndex(fn).decls[name]
	return decl.node, ok
}

// indexBodyDeclarations records each variable a function body declares,
// outside the function literals it holds, with its value or type. The first
// declaration of a name in walk order wins, as a search for it would stop
// there.
func (s *goEntryScope) indexBodyDeclarations(node *sitter.Node, index *goBodyIndex) {
	if node == nil {
		return
	}
	declare := func(name string, value *sitter.Node) {
		if _, seen := index.decls[name]; !seen {
			index.decls[name] = goLocalDecl{node: value}
		}
	}
	switch node.Type() {
	case goNodeShortVarDeclaration:
		left := node.ChildByFieldName(goFieldLeft)
		for i := 0; left != nil && i < int(left.NamedChildCount()); i++ {
			declare(left.NamedChild(i).Content(s.src), goListElement(node.ChildByFieldName(goFieldRight), i))
		}
	case goNodeVarSpec:
		vars := make(map[string]*sitter.Node)
		s.recordVarSpec(node, vars)
		for i := 0; i < int(node.NamedChildCount()); i++ {
			if name := node.NamedChild(i).Content(s.src); vars[name] != nil {
				declare(name, vars[name])
			}
		}
	case goNodeFuncLiteral:
		return
	}
	for i := 0; i < int(node.NamedChildCount()); i++ {
		s.indexBodyDeclarations(node.NamedChild(i), index)
	}
}

func (s *goEntryScope) parameterType(params *sitter.Node, name string) (*sitter.Node, bool) {
	for i := 0; params != nil && i < int(params.NamedChildCount()); i++ {
		param := params.NamedChild(i)
		if param.Type() != goNodeParameterDecl {
			continue
		}
		for j := 0; j < int(param.NamedChildCount()); j++ {
			if id := param.NamedChild(j); id.Type() == goNodeIdentifier && id.Content(s.src) == name {
				return param.ChildByFieldName(goFieldType), true
			}
		}
	}
	return nil, false
}

// interfaceMethodMark reports whether a method has the name and parameter
// types of a catalog interface method, each parameter type resolved through
// the file's imports: ServeHTTP(http.ResponseWriter, *http.Request).
func (s *goEntryScope) interfaceMethodMark(decl *FunctionDecl) (EntryMark, bool) {
	entries := entryCatalog().Entries(entryLanguageGo, entrypoints.ShapeInterfaceMethod)
	for i := range entries {
		entry := &entries[i]
		if !entry.HasName(decl.ID.Name) || len(decl.Parameters) != len(entry.ParameterTypes) {
			continue
		}
		matches := true
		for j, want := range entry.ParameterTypes {
			matches = matches && s.parameterMatches(entry, decl.Parameters[j].Type, want)
		}
		if matches {
			return catalogEntryMark(entry), true
		}
	}
	return EntryMark{}, false
}

func (s *goEntryScope) parameterMatches(entry *entrypoints.Entry, written, want string) bool {
	pointer := strings.HasPrefix(want, "*")
	if strings.HasPrefix(written, "*") != pointer {
		return false
	}
	qualifier, name, ok := strings.Cut(strings.TrimPrefix(written, "*"), ".")
	return ok && name == strings.TrimPrefix(want, "*") && entry.Covers(s.analysis.Imports[qualifier])
}

// registeredHandlers records as EntryRefs the handlers the file passes to a
// catalog registration call or handler field, and the methods of the types
// that embed a catalog supertype.
func (s *goEntryScope) registeredHandlers(root *sitter.Node, packagePath string) {
	analysis := s.analysis
	var walk func(node *sitter.Node)
	walk = func(node *sitter.Node) {
		switch node.Type() {
		case goNodeCallExpression:
			s.serverRegistration(node)
			if entry, ok := s.registration(node); ok {
				args := node.ChildByFieldName("arguments")
				for i := 0; i < int(args.NamedChildCount()); i++ {
					analysis.EntryRefs = s.appendHandlerRef(analysis.EntryRefs, args.NamedChild(i), packagePath, catalogEntryMark(&entry))
				}
			}
		case goNodeCompositeLiteral:
			s.handlerFields(node, packagePath)
		case goNodeAssignmentStmt:
			s.assignedHandlerFields(node, packagePath)
		case goNodeTypeSpec:
			s.embeddedSupertypes(node, packagePath)
		}
		for i := 0; i < int(node.NamedChildCount()); i++ {
			walk(node.NamedChild(i))
		}
	}
	walk(root)
}

// registration returns the catalog entry a call registers handlers with:
// http.HandleFunc("/x", h), mux.Handle("/x", h) on a ServeMux,
// r.Get("/x", h) on a chi router. The receiver must come from the entry's
// package.
func (s *goEntryScope) registration(call *sitter.Node) (entrypoints.Entry, bool) {
	function := call.ChildByFieldName(goFieldFunction)
	args := call.ChildByFieldName("arguments")
	if function == nil || args == nil || function.Type() != goNodeSelectorExpression {
		return entrypoints.Entry{}, false
	}
	field := function.ChildByFieldName(goFieldField)
	catalog := entryCatalog()
	if field == nil || !catalog.Named(entryLanguageGo, entrypoints.ShapeRegistrationCall, field.Content(s.src)) {
		return entrypoints.Entry{}, false
	}
	operand := function.ChildByFieldName(goFieldOperand)
	var pkg string
	if pkgPath, ok := s.analysis.Imports[operand.Content(s.src)]; ok && operand.Type() == goNodeIdentifier && !s.shadowed(operand) {
		pkg = pkgPath
	} else {
		pkg = s.origin(operand, 0).pkg
	}
	entry, ok := catalog.Match(entryLanguageGo, entrypoints.ShapeRegistrationCall, pkg, "", field.Content(s.src))
	if !ok || (entry.Path == entrypoints.PathRequired && !goRegistersPath(args)) {
		return entrypoints.Entry{}, false
	}
	return entry, true
}

// goRegistersPath reports whether a registration's first argument can be a
// path or a method (a literal, a constant, http.MethodGet, []string{...})
// followed by at least one more argument.
func goRegistersPath(args *sitter.Node) bool {
	if args.NamedChildCount() < 2 {
		return false
	}
	switch args.NamedChild(0).Type() {
	case goNodeInterpretedString, "raw_string_literal", goNodeIdentifier, goNodeSelectorExpression, goNodeCompositeLiteral:
		return true
	}
	return false
}

// handlerFields records the handlers of a catalog struct literal, as the
// RunE of &cobra.Command{RunE: run}.
func (s *goEntryScope) handlerFields(literal *sitter.Node, packagePath string) {
	s.literalHandlerFields(literal.ChildByFieldName(goFieldType), literal.ChildByFieldName("body"), packagePath)
}

// literalHandlerFields reads the elements of a literal of type typ. A literal
// inside a slice, an array or a map may leave its type out
// (`[]*cli.Command{{Name: "sign", Action: sign}}`): it is the element type.
func (s *goEntryScope) literalHandlerFields(typ, body *sitter.Node, packagePath string) {
	if typ == nil || body == nil {
		return
	}
	element := goElementType(typ)
	entries := s.handlerFieldEntries(typ)
	if element == nil && len(entries) == 0 {
		return
	}
	for i := 0; i < int(body.NamedChildCount()); i++ {
		key, value := goLiteralElement(body.NamedChild(i))
		if value == nil {
			continue
		}
		if value.Type() == goNodeLiteralValue {
			s.literalHandlerFields(element, value, packagePath)
			continue
		}
		for _, entry := range entries {
			if key != nil && entry.HasName(key.Content(s.src)) {
				s.analysis.EntryRefs = s.appendHandlerRef(s.analysis.EntryRefs, value, packagePath, catalogEntryMark(entry))
			}
		}
	}
}

// handlerFieldEntries lists the catalog entries for a struct type written
// pkg.Type or *pkg.Type.
func (s *goEntryScope) handlerFieldEntries(typ *sitter.Node) []*entrypoints.Entry {
	if typ != nil && typ.Type() == goNodePointerType && typ.NamedChildCount() > 0 {
		typ = typ.NamedChild(0)
	}
	if typ == nil || typ.Type() != goNodeQualifiedType || typ.ChildByFieldName("name") == nil {
		return nil
	}
	name := typ.ChildByFieldName("name").Content(s.src)
	pkg := s.origin(typ, 0).pkg
	var out []*entrypoints.Entry
	entries := entryCatalog().Entries(entryLanguageGo, entrypoints.ShapeHandlerField)
	for i := range entries {
		if entry := &entries[i]; entry.Covers(pkg) && entry.HasType(name) {
			out = append(out, entry)
		}
	}
	return out
}

func handlerFieldNamed(entries []*entrypoints.Entry, name string) bool {
	return slices.ContainsFunc(entries, func(entry *entrypoints.Entry) bool { return entry.HasName(name) })
}

// goElementType is the element type of a slice, array or map type, or nil.
func goElementType(typ *sitter.Node) *sitter.Node {
	if typ == nil {
		return nil
	}
	switch typ.Type() {
	case "slice_type", "array_type", "implicit_length_array_type":
		return typ.ChildByFieldName("element")
	case "map_type":
		return typ.ChildByFieldName("value")
	}
	return nil
}

// goLiteralElement splits an element of a literal into its key, nil when it
// has none, and its value.
func goLiteralElement(element *sitter.Node) (key, value *sitter.Node) {
	switch element.Type() {
	case "keyed_element":
		if element.NamedChildCount() != 2 {
			return nil, nil
		}
		key, value = goUnwrapElement(element.NamedChild(0)), element.NamedChild(1)
	case "comment":
		return nil, nil
	default:
		value = element
	}
	return key, goUnwrapElement(value)
}

func goUnwrapElement(element *sitter.Node) *sitter.Node {
	if element.Type() == "literal_element" && element.NamedChildCount() == 1 {
		return element.NamedChild(0)
	}
	return element
}

// embeddedSupertypes records the methods of a struct type that embeds a
// catalog type from an imported package: every exported method of a type
// embedding a generated gRPC Unimplemented...Server.
func (s *goEntryScope) embeddedSupertypes(spec *sitter.Node, packagePath string) {
	name := spec.ChildByFieldName("name")
	typ := spec.ChildByFieldName(goFieldType)
	if name == nil || typ == nil || typ.Type() != goNodeStructType || typ.NamedChildCount() == 0 {
		return
	}
	entries := entryCatalog().Entries(entryLanguageGo, entrypoints.ShapeSupertype)
	for _, embedded := range goEmbeddedQualifiedTypes(typ) {
		typeName := embedded.ChildByFieldName("name").Content(s.src)
		pkg := s.origin(embedded, 0).pkg
		for i := range entries {
			entry := &entries[i]
			if entry.Covers(pkg) && entry.HasType(typeName) {
				refs := supertypeRefs(entry, FunctionID{Package: packagePath, Type: name.Content(s.src)})
				if service, ok := strings.CutPrefix(typeName, "Unimplemented"); ok {
					for j := range refs {
						refs[j].EmbeddedInterface = FunctionID{Package: pkg, Type: service}
					}
				}
				s.analysis.EntryRefs = append(s.analysis.EntryRefs, refs...)
			}
		}
	}
}

// goEmbeddedQualifiedTypes returns the embedded fields of a struct type that
// name a type of an imported package, as pb.UnimplementedKeysServer or
// *pb.UnimplementedKeysServer.
func goEmbeddedQualifiedTypes(typ *sitter.Node) []*sitter.Node {
	var out []*sitter.Node
	fields := typ.NamedChild(0)
	for i := 0; i < int(fields.NamedChildCount()); i++ {
		field := fields.NamedChild(i)
		embedded := field.ChildByFieldName(goFieldType)
		if field.Type() != javaNodeFieldDeclaration || field.ChildByFieldName("name") != nil || embedded == nil {
			continue
		}
		if embedded.Type() == goNodePointerType && embedded.NamedChildCount() > 0 {
			embedded = embedded.NamedChild(0)
		}
		if embedded.Type() == goNodeQualifiedType && embedded.ChildByFieldName("name") != nil {
			out = append(out, embedded)
		}
	}
	return out
}

// supertypeRefs names the methods of owner an entry makes entry points:
// every exported one for names "*", else the ones it names.
func supertypeRefs(entry *entrypoints.Entry, owner FunctionID) []EntryRef {
	mark := catalogEntryMark(entry)
	if entry.HasName(entrypoints.AnyName) {
		return []EntryRef{{Function: owner, AllExported: true, Mark: mark}}
	}
	refs := make([]EntryRef, 0, len(entry.Names))
	for _, name := range entry.Names {
		refs = append(refs, EntryRef{Function: FunctionID{Package: owner.Package, Type: owner.Type, Name: name}, Mark: mark})
	}
	return refs
}

// appendHandlerRef adds the function an argument names: a function of the
// package, an exported function of an imported package, or a method value
// whose receiver's type the file declares (signer.sign where signer :=
// &api{}), also through a conversion such as http.HandlerFunc(h). A method
// value whose receiver type cannot be resolved is dropped: matching the
// method by name alone would make every same-named method an entry point.
func (s *goEntryScope) appendHandlerRef(refs []EntryRef, arg *sitter.Node, packagePath string, mark EntryMark) []EntryRef {
	if arg.Type() == "literal_element" && arg.NamedChildCount() == 1 {
		arg = arg.NamedChild(0)
	}
	switch arg.Type() {
	case goNodeIdentifier:
		return append(refs, EntryRef{Function: FunctionID{Package: packagePath, Name: arg.Content(s.src)}, Mark: mark})
	case goNodeSelectorExpression:
		operand := arg.ChildByFieldName(goFieldOperand)
		field := arg.ChildByFieldName(goFieldField)
		if operand == nil || field == nil {
			return refs
		}
		if imported, ok := s.analysis.Imports[operand.Content(s.src)]; ok && operand.Type() == goNodeIdentifier && !s.shadowed(operand) {
			return append(refs, EntryRef{Function: FunctionID{Package: imported, Name: field.Content(s.src)}, Mark: mark})
		}
		if owner := s.origin(operand, 0); owner.localType != "" {
			return append(refs, EntryRef{Function: FunctionID{Package: packagePath, Type: owner.localType, Name: field.Content(s.src)}, Mark: mark})
		}
	case goNodeCallExpression, goNodeTypeConversion:
		if inner := arg.ChildByFieldName("arguments"); inner != nil && inner.NamedChildCount() == 1 {
			return s.appendHandlerRef(refs, inner.NamedChild(0), packagePath, mark)
		}
	}
	return refs
}
