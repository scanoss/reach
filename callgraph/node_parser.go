// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/rs/zerolog/log"
	sitter "github.com/smacker/go-tree-sitter"
	"github.com/smacker/go-tree-sitter/javascript"
	"github.com/smacker/go-tree-sitter/typescript/tsx"
	"github.com/smacker/go-tree-sitter/typescript/typescript"
)

const (
	nodeCallExpression        = "call_expression"
	nodeMemberExpression      = "member_expression"
	nodePairPattern           = "pair_pattern"
	nodeVariableDeclarator    = "variable_declarator"
	nodeFunctionDeclaration   = "function_declaration"
	nodeGeneratorDeclaration  = "generator_function_declaration"
	nodeArrowFunction         = "arrow_function"
	nodeObjectPattern         = "object_pattern"
	nodeAssignmentPattern     = "assignment_pattern"
	nodeFunctionExpression    = "function_expression"
	nodeMethodDefinition      = "method_definition"
	nodeReturnStatement       = "return_statement"
	nodeNewExpression         = "new_expression"
	nodeClassExpression       = "class"
	nodeObjectLiteral         = "object"
	nodeFieldDefinition       = "field_definition"
	nodePublicFieldDefinition = "public_field_definition"
	nodeAssignmentExpression  = "assignment_expression"
)

// NodeParser extracts JavaScript and TypeScript imports, declarations, and calls.
type NodeParser struct {
	javascript   *sitter.Parser
	typescript   *sitter.Parser
	tsx          *sitter.Parser
	includeTests bool
	anchors      callAnchors
	// file and scope carry the declared types of the file and of the function
	// being parsed while ParseFile runs; see node_receiver_types.go.
	file  *nodeFileTypes
	scope *nodeScope
	// names caches the names each scope of the file binds while ParseFile
	// runs.
	names *nodeScopeNames
	// values indexes the bindings of the file being parsed, for argument
	// provenance; see node_value_index.go.
	values *nodeValueIndex
	// readScope names the function whose body is being walked for calls, and
	// reads collects the property reads found there (node_property_read.go).
	readScope *nodeReadScope
	reads     []nodePropertyReadSite
	// keys holds the keys of the file's functions that share one with
	// another function of the module (node_function_keys.go).
	keys *nodeFunctionKeys
	// flowReturns records the value flow trees of calls and returns
	// (WithFlowReturns, node_flow_sources.go).
	flowReturns bool
	// argumentLiterals gives call arguments their LITERAL nodes (WithArgumentLiterals).
	argumentLiterals bool
	flowCache        *nodeFlowScopes
	flowB            *flowBuild
}

// NewNodeParser creates a parser for JavaScript, TypeScript, and TSX source files.
func NewNodeParser(opts ...ParserOption) *NodeParser {
	cfg := newParserConfig(opts)
	return &NodeParser{
		javascript:       newTreeSitterParser(javascript.GetLanguage()),
		typescript:       newTreeSitterParser(typescript.GetLanguage()),
		tsx:              newTreeSitterParser(tsx.GetLanguage()),
		includeTests:     cfg.includeTests,
		flowReturns:      cfg.flowReturns,
		argumentLiterals: cfg.argumentLiterals,
	}
}

func newTreeSitterParser(language *sitter.Language) *sitter.Parser {
	parser := sitter.NewParser()
	parser.SetLanguage(language)
	return parser
}

// CloneParser returns an independent parser for parallel directory parsing.
func (p *NodeParser) CloneParser() Parser {
	return NewNodeParser(WithIncludeTests(p.includeTests), WithFlowReturns(p.flowReturns), WithArgumentLiterals(p.argumentLiterals))
}

// SubPackagePath constructs a child module path.
func (p *NodeParser) SubPackagePath(parentPath, dirName string) string {
	if parentPath == "" {
		return dirName
	}
	return parentPath + "/" + dirName
}

// PackageSeparator returns the npm package-path separator.
func (p *NodeParser) PackageSeparator() string { return "/" }

// MaxNodeSourceBytes bounds the JavaScript and TypeScript files reach reads.
// A file past it is a bundle (emscripten glue, an asm.js build, a webpack or
// rollup output), not authored source: parsing it costs a superlinear share
// of the scan and gives no call a reader can follow. The value keeps parity
// with crypto-finder 0.54.0, whose opengrep target selection never read a
// file over 1,000,000 bytes (opengrep's --max-target-bytes default).
const MaxNodeSourceBytes = 1_000_000

// ErrNodeSourceTooLarge marks a file refused because it is larger than
// MaxNodeSourceBytes. Every reader of JavaScript or TypeScript source (the
// parser, NodeModuleExports, NodeCodeNames) wraps it, so a caller can tell a
// skipped bundle from an unreadable file with errors.Is.
var ErrNodeSourceTooLarge = errors.New("source file larger than the node source cap")

// readNodeSource reads a JavaScript or TypeScript file, refusing one larger
// than MaxNodeSourceBytes before reading it.
func readNodeSource(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if info.Size() > MaxNodeSourceBytes {
		return nil, fmt.Errorf("%d bytes, cap %d: %w", info.Size(), MaxNodeSourceBytes, ErrNodeSourceTooLarge)
	}
	return os.ReadFile(path)
}

// ParseDirectory parses supported JavaScript and TypeScript files in dir.
func (p *NodeParser) ParseDirectory(dir, packagePath string) ([]*FileAnalysis, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("callgraph: node parser: read directory %s: %w", dir, err)
	}

	analyses := make([]*FileAnalysis, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !p.supportsFile(entry.Name()) || (!p.includeTests && isNodeTestFile(entry.Name())) {
			continue
		}
		filePath := filepath.Join(dir, entry.Name())
		analysis, parseErr := p.ParseFile(filePath, packagePath)
		if errors.Is(parseErr, ErrNodeSourceTooLarge) {
			// Not parsed, not lost: the warning names the file a scan leaves
			// out of the graph.
			log.Warn().Err(parseErr).Str("file", filePath).Str("package", packagePath).Msg("callgraph: node parser: skipping file over the source size cap")
			continue
		}
		if parseErr != nil {
			log.Error().Err(parseErr).Str("file", filePath).Str("package", packagePath).Msg("failed to parse file")
			continue
		}
		analyses = append(analyses, analysis)
	}
	return analyses, nil
}

func (p *NodeParser) supportsFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts":
		return true
	default:
		return false
	}
}

func isNodeTestFile(name string) bool {
	lower := strings.ToLower(name)
	return strings.Contains(lower, ".test.") || strings.Contains(lower, ".spec.") || strings.HasPrefix(lower, "test_")
}

// nodeModulePath scopes a function identity to the FILE rather than to its
// directory, because in Node a file IS a module: `src/alpha.js` and
// `src/beta.js` are different modules however they name their exports.
//
// Keying on the directory alone puts two same-named functions on one identity,
// and only one of them survives: `index.js` beside `utils.js`, each exporting a
// `hash()`, is ordinary Node layout.
//
// The extension is dropped so that `a.js`, `a.ts` and `a.tsx` are one module —
// which is what a Node resolver does — and the separator is "/" so the key
// reads as the path it is. A file directly in the package root yields the
// package path unchanged, which keeps single-file packages stable.
func nodeModulePath(packagePath, filePath string) string {
	base := filepath.Base(filePath)
	// A dotfile whose whole name is its extension (".js") keeps that name:
	// trimming it empties the base, and an empty base falls back to the package
	// path, which is the key its parent directory's `b.js` already holds.
	if ext := filepath.Ext(base); ext != "" && ext != base {
		stem := strings.TrimSuffix(base, ext)
		// `a.ts` beside `a.mjs` would share one identity and the later file
		// would replace the other's declarations. The file a resolver picks
		// for './a' keeps the extension-less key; the others keep their
		// extension.
		if shadowedByNodeSibling(filePath, stem, ext) {
			stem = base
		}
		base = stem
	}
	if base == "" {
		return packagePath
	}
	if packagePath == "" {
		return base
	}
	return packagePath + "/" + base
}

// shadowedByNodeSibling reports whether a file of the same directory and stem
// has an extension a Node resolver tries before ext.
func shadowedByNodeSibling(filePath, stem, ext string) bool {
	dir := filepath.Dir(filePath)
	for _, candidate := range nodeSourceExtensions {
		if strings.EqualFold(candidate, ext) {
			return false
		}
		if info, err := os.Stat(filepath.Join(dir, stem+candidate)); err == nil && !info.IsDir() {
			return true
		}
	}
	return false
}

// ParseFile parses one JavaScript or TypeScript source file.
func (p *NodeParser) ParseFile(filePath, packagePath string) (*FileAnalysis, error) {
	src, err := readNodeSource(filePath)
	if err != nil {
		return nil, fmt.Errorf("callgraph: node parser: read %s: %w", filePath, err)
	}
	if p.parserForFile(filePath) == nil {
		return nil, fmt.Errorf("callgraph: node parser: unsupported source file %s", filePath)
	}
	tree, err := p.parseSource(filePath, src)
	if err != nil {
		return nil, fmt.Errorf("callgraph: node parser: parse %s: %w", filePath, err)
	}
	defer tree.Close()
	defer p.anchors.reset()
	p.names = newNodeScopeNames()
	defer func() { p.names = nil }()
	p.reads = nil

	analysis := &FileAnalysis{
		FilePath:    filePath,
		PackageName: filepath.Base(packagePath),
		PackagePath: packagePath,
		Imports:     make(map[string]string),
	}
	root := tree.RootNode()
	bindings := make(nodeBindings)
	extractNodeImports(root, src, bindings)
	analysis.NodeImports = collectNodeImports(root, src)
	projectImports := nodeProjectImports(bindings, filePath, packagePath)
	resolveNodeRelativeImports(bindings, filePath, packagePath)
	for name, binding := range bindings {
		analysis.Imports[name] = binding.module
	}
	for name := range collectNodeLocalNames(nil, root, src) {
		if _, imported := bindings[name]; !imported {
			bindings[name] = nodeBinding{}
		}
	}
	// Identities and same-file call targets are scoped to the module, not the
	// package: see nodeModulePath. analysis.PackagePath keeps the package so the
	// import map and the package name are unaffected.
	modulePath := nodeModulePath(packagePath, filePath)
	p.values = newNodeValueIndex(root, src, filePath, packagePath, modulePath)
	defer func() { p.values = nil }()
	p.file = newNodeFileTypes(p, root, src, modulePath, bindings, projectImports)
	defer func() { p.file, p.scope = nil, nil }()
	p.file.filePath, p.file.pkgPath = filePath, packagePath
	analysis.nodeInstances = p.file.instances
	analysis.nodeDefaultClass = p.file.defaultClass
	analysis.nodeAssignedProps = p.file.assignedProps
	p.extractDeclarations(root, src, filePath, modulePath, bindings, analysis)
	if keys := disambiguateNodeFunctions(analysis.Functions); keys != nil {
		// Two functions share a key: declare them again under keys of their
		// own, so that each one's reads and calls carry it.
		p.keys = keys
		defer func() { p.keys = nil }()
		analysis.Functions, analysis.Supertypes, analysis.nodeSupertypeOwners = nil, nil, nil
		p.reads = nil
		p.extractDeclarations(root, src, filePath, modulePath, bindings, analysis)
	}
	p.recordNodeNamedValues(root, analysis)
	if decl := p.moduleInitDecl(root, src, filePath, packagePath, modulePath, bindings); decl != nil {
		analysis.Functions = append(analysis.Functions, *decl)
	}
	entries := &nodeEntryFile{root: root, src: src, filePath: filePath, pkgPath: packagePath, modulePath: modulePath, bindings: bindings, project: projectImports}
	analysis.EntryRefs = entries.refs()
	analysis.valueOrigins = entries.exportedValues()
	entries.dropUnusedMain(analysis.Functions)
	analysis.NodeObjectLiterals = collectNodeObjectLiterals(root, src, analysis.Functions, modulePath)
	if p.argumentLiterals {
		attachLiteralArguments(root, src, nodeBindingSyntax, analysis.Functions, p.values.disabled)
	}
	analysis.nodePropertyReads = p.takeNodePropertyReads()
	analysis.nodeReExports = collectNodeReExports(root, src, filePath, packagePath, bindings)
	return analysis, nil
}

func (p *NodeParser) parserForFile(path string) *sitter.Parser {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".ts", ".mts", ".cts":
		return p.typescript
	case ".tsx":
		return p.tsx
	case ".js", ".jsx", ".mjs", ".cjs":
		return p.javascript
	default:
		return nil
	}
}

// parseSource parses src with the grammar its file's extension names. A
// JavaScript file that grammar cannot read and the TSX grammar reads whole
// is JavaScript with type annotations (Flow: `function load<T>(a: A): T`,
// `adapter: any;` in a class), which the TSX grammar spells the same way; it
// is read as TSX. The JavaScript grammar drops such a function, or the class
// members after an annotation, into an error node, and with them every call
// they make. A nil tree with no error is a file of no supported extension.
func (p *NodeParser) parseSource(path string, src []byte) (*sitter.Tree, error) {
	parser := p.parserForFile(path)
	if parser == nil {
		return nil, nil
	}
	tree, err := parser.ParseCtx(context.TODO(), nil, src)
	if err != nil || parser != p.javascript || !tree.RootNode().HasError() {
		return tree, err
	}
	typed, err := p.tsx.ParseCtx(context.TODO(), nil, src)
	if err != nil || typed.RootNode().HasError() {
		if typed != nil {
			typed.Close()
		}
		return tree, nil
	}
	tree.Close()
	return typed, nil
}

// nodeBinding is what a module-level name refers to: the module it was
// imported from and the dotted path of the export it names inside that module.
// An empty member is the module itself. `const EC = require('elliptic').ec`,
// `import { ec as EC } from 'elliptic'` and `const { ec: EC } =
// require('elliptic')` all bind EC to {elliptic, ec}, so `new EC(..)` is
// elliptic.ec.<init> however the consumer spelled the import. An empty module
// is a variable the module declares itself, such as
// `const ec = new EC('secp256k1')`.
type nodeBinding struct {
	module string
	member string
	// isDefault marks a default import, `import X from 'm'`, which unlike a
	// namespace import names the module's default export.
	isDefault bool
}

type nodeBindings map[string]nodeBinding

// lookup returns the import that name refers to unless a local declaration
// shadows it.
func (b nodeBindings) lookup(locals map[string]bool, name string) (nodeBinding, bool) {
	return b.lookupNames(nodeNameSet{locals}, name)
}

// lookupNames is lookup with the locals held as a nodeNameSet.
func (b nodeBindings) lookupNames(locals nodeNameSet, name string) (nodeBinding, bool) {
	if locals.has(name) {
		return nodeBinding{}, false
	}
	binding, ok := b[name]
	return binding, ok && binding.module != ""
}

// webCryptoScope reads the bindings and locals the way WebCrypto receiver
// resolution needs them: an import binds a name, a local declaration shadows
// the global crypto object.
func (b nodeBindings) webCryptoScope(locals map[string]bool) webCryptoScope {
	return b.webCryptoScopeNames(nodeNameSet{locals})
}

// webCryptoScopeNames is webCryptoScope with the locals held as a nodeNameSet.
func (b nodeBindings) webCryptoScopeNames(locals nodeNameSet) webCryptoScope {
	return webCryptoScope{
		bound:    func(name string) (nodeBinding, bool) { return b.lookupNames(locals, name) },
		declared: locals.has,
	}
}

// withModuleVariables returns a function's locals plus the variables the
// module declares, so a call on a module variable records its receiver. That
// is how a variable the module binds once, as elliptic consumers do with their
// curve context, reaches the functions that use it.
func (b nodeBindings) withModuleVariables(own map[string]bool) map[string]bool {
	locals := make(map[string]bool, len(own))
	for name := range own {
		locals[name] = true
	}
	for name, binding := range b {
		if binding.module == "" {
			locals[name] = true
		}
	}
	return locals
}

// moduleReceivers lists, sorted, the module variables that calls use as their
// receiver and that the function does not declare itself.
func (b nodeBindings) moduleReceivers(calls []FunctionCall, own map[string]bool) []string {
	seen := make(map[string]bool)
	for i := range calls {
		name := calls[i].ReceiverVar
		if binding, ok := b[name]; ok && binding.module == "" && !own[name] {
			seen[name] = true
		}
	}
	names := make([]string, 0, len(seen))
	for name := range seen {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// qualify appends a dotted access path to the binding and splits the result
// into the package path that owns the last segment and that segment. A
// leading `default` is dropped: the default export of a CommonJS module is the
// module itself, which is how the contracts spell it, and it is what tsc's
// __importDefault and an ESM default import both reach.
func (b nodeBinding) qualify(path ...string) (pkg, last string) {
	var segments []string
	for _, part := range append([]string{b.member}, path...) {
		if part != "" {
			segments = append(segments, strings.Split(part, ".")...)
		}
	}
	if len(segments) > 0 && segments[0] == "default" {
		segments = segments[1:]
	}
	if len(segments) == 0 {
		return b.module, ""
	}
	pkg = b.module
	if len(segments) > 1 {
		pkg += "." + strings.Join(segments[:len(segments)-1], ".")
	}
	return pkg, segments[len(segments)-1]
}

// qualifyValue is qualify for a binding used as a value: a call or a `new`
// of it. The module itself, which qualify leaves without a last segment, is
// spelled as its default export, so the key never depends on the local name
// a consumer gave it: `const kk = require('m'); kk(x)`, `import f from 'm'`,
// `import * as ns from 'm'`, `require('m')(x)` and `m.default(x)` all call
// m.default, and `new X()` of any of them constructs m.(default).
func (b nodeBinding) qualifyValue(path ...string) (pkg, last string) {
	pkg, last = b.qualify(path...)
	if last == "" {
		last = nodeDefaultKeyword
	}
	return pkg, last
}

func extractNodeImports(node *sitter.Node, src []byte, bindings nodeBindings) {
	if node == nil {
		return
	}
	switch node.Type() {
	case "import_statement":
		extractNodeESImport(node, src, bindings)
		return
	case nodeVariableDeclarator:
		extractNodeRequireImport(node, src, bindings)
	case nodeAssignmentExpression:
		extractNodeAssignedRequire(node, src, bindings)
	}
	for i := 0; i < int(node.ChildCount()); i++ {
		extractNodeImports(node.Child(i), src, bindings)
	}
}

// extractNodeAssignedRequire binds a name that is declared first and assigned a
// require later, the shape Babel emits for a conditional require:
// `let AES; AES = require('crypto-js/aes');`. The name binds as
// `const AES = require('crypto-js/aes')` would. A name a declaration or an
// earlier assignment already binds to another module keeps that binding.
func extractNodeAssignedRequire(node *sitter.Node, src []byte, bindings nodeBindings) {
	left := node.ChildByFieldName("left")
	if left == nil || left.Type() != goNodeIdentifier {
		return
	}
	binding, ok := nodeRequireBinding(node.ChildByFieldName("right"), src)
	if !ok {
		return
	}
	name := left.Content(src)
	if prior, bound := bindings[name]; bound && (prior.module != binding.module || prior.member != binding.member) {
		return
	}
	bindings[name] = binding
}

func extractNodeESImport(node *sitter.Node, src []byte, bindings nodeBindings) {
	if name, module, ok := nodeImportRequireClause(node, src); ok {
		bindings[name] = nodeBinding{module: module}
		return
	}
	source := node.ChildByFieldName("source")
	if source == nil {
		return
	}
	module := unquoteNodeString(source.Content(src))
	if module == "" {
		return
	}
	for i := 0; i < int(node.ChildCount()); i++ {
		child := node.Child(i)
		if child.Type() == "import_clause" {
			recordNodeImportAliases(child, src, module, bindings)
		}
	}
}

// nodeImportRequireClause reads TypeScript's `import x = require('m')`: the
// local name and the module, which x binds as `const x = require('m')` does.
func nodeImportRequireClause(statement *sitter.Node, src []byte) (name, module string, ok bool) {
	for i := 0; i < int(statement.NamedChildCount()); i++ {
		clause := statement.NamedChild(i)
		if clause.Type() != nodeImportRequireNode {
			continue
		}
		source := clause.ChildByFieldName("source")
		if source == nil || clause.NamedChildCount() == 0 || clause.NamedChild(0).Type() != goNodeIdentifier {
			return "", "", false
		}
		module = unquoteNodeString(source.Content(src))
		return clause.NamedChild(0).Content(src), module, module != ""
	}
	return "", "", false
}

func recordNodeImportAliases(node *sitter.Node, src []byte, module string, bindings nodeBindings) {
	if node == nil {
		return
	}
	switch node.Type() {
	case goNodeIdentifier:
		bindings[node.Content(src)] = nodeBinding{module: module, isDefault: node.Parent() != nil && node.Parent().Type() == "import_clause"}
		return
	case "import_specifier":
		name := node.ChildByFieldName("name")
		if name == nil {
			return
		}
		local := name
		if alias := node.ChildByFieldName("alias"); alias != nil {
			local = alias
		}
		bindings[local.Content(src)] = nodeBinding{module: module, member: unquoteNodeString(name.Content(src))}
		return
	}
	for i := 0; i < int(node.ChildCount()); i++ {
		recordNodeImportAliases(node.Child(i), src, module, bindings)
	}
}

func extractNodeRequireImport(node *sitter.Node, src []byte, bindings nodeBindings) {
	name := node.ChildByFieldName("name")
	binding, ok := nodeRequireBinding(node.ChildByFieldName("value"), src)
	if !ok || name == nil {
		return
	}
	switch name.Type() {
	case goNodeIdentifier:
		bindings[name.Content(src)] = binding
	case nodeObjectPattern:
		for i := 0; i < int(name.NamedChildCount()); i++ {
			item := name.NamedChild(i)
			switch item.Type() {
			case nodeShorthandPattern:
				bindings[item.Content(src)] = nodeBinding{module: binding.module, member: joinNodeMember(binding.member, item.Content(src))}
			case nodePairPattern:
				key := item.ChildByFieldName("key")
				alias := item.ChildByFieldName("value")
				if key != nil && alias != nil && alias.Type() == goNodeIdentifier {
					bindings[alias.Content(src)] = nodeBinding{module: binding.module, member: joinNodeMember(binding.member, unquoteNodeString(key.Content(src)))}
				}
			}
		}
	}
}

func joinNodeMember(member, name string) string {
	if member == "" {
		return name
	}
	return member + "." + name
}

// nodeRequireBinding reads the value of a require-style declarator:
// `require('m')`, a member of it such as `require('m').a.b`, or either wrapped
// in the interop helper a compiler emits for an import, as in tsc's
// `__importStar(require('m'))` and `tslib_1.__importDefault(require('m'))` or
// Babel's `_interopRequireWildcard(require('m'))`.
func nodeRequireBinding(node *sitter.Node, src []byte) (nodeBinding, bool) {
	if node == nil {
		return nodeBinding{}, false
	}
	switch node.Type() {
	case nodeMemberExpression:
		object := node.ChildByFieldName("object")
		property := node.ChildByFieldName("property")
		binding, ok := nodeRequireBinding(object, src)
		if !ok || property == nil {
			return nodeBinding{}, false
		}
		binding.member = joinNodeMember(binding.member, property.Content(src))
		return binding, true
	case nodeCallExpression:
		function := node.ChildByFieldName("function")
		arguments := node.ChildByFieldName("arguments")
		if function == nil || arguments == nil || arguments.NamedChildCount() != 1 {
			return nodeBinding{}, false
		}
		arg := arguments.NamedChild(0)
		if isNodeImportInteropHelper(function, src) {
			return nodeRequireBinding(arg, src)
		}
		if function.Type() != goNodeIdentifier || function.Content(src) != "require" || arg.Type() != "string" {
			return nodeBinding{}, false
		}
		module := unquoteNodeString(arg.Content(src))
		return nodeBinding{module: module}, module != ""
	}
	return nodeBinding{}, false
}

func isNodeImportInteropHelper(function *sitter.Node, src []byte) bool {
	name := function
	if function.Type() == nodeMemberExpression {
		name = function.ChildByFieldName("property")
	}
	if name == nil {
		return false
	}
	return isNodeImportInteropHelperName(name.Content(src))
}

// isNodeImportInteropHelperName reports the name of an interop helper a
// compiler or bundler emits, tsc's and Babel's and the ones Rollup defines
// locally, with the `$1` suffix a bundler adds to a second copy.
func isNodeImportInteropHelperName(name string) bool {
	if dollar := strings.LastIndexByte(name, '$'); dollar > 0 && dollar < len(name)-1 && strings.Trim(name[dollar+1:], "0123456789") == "" {
		name = name[:dollar]
	}
	switch name {
	case "__importStar", "__importDefault", "_interopRequireWildcard", "_interopRequireDefault", "_interopNamespace", "_interopNamespaceDefault", "_interopDefaultLegacy":
		return true
	}
	return false
}

func unquoteNodeString(value string) string {
	return strings.Trim(strings.TrimSpace(value), "\"'`")
}

func (p *NodeParser) extractDeclarations(node *sitter.Node, src []byte, filePath, packagePath string, bindings nodeBindings, analysis *FileAnalysis) {
	if node == nil {
		return
	}
	switch node.Type() {
	case nodeFunctionDeclaration, nodeGeneratorDeclaration:
		if decl := p.parseNodeFunction(node, src, filePath, packagePath, "", "", bindings); decl != nil {
			analysis.Functions = append(analysis.Functions, *decl)
		}
		p.extractDeclarations(node.ChildByFieldName("body"), src, filePath, packagePath, bindings, analysis)
		return
	case "lexical_declaration", "variable_declaration":
		p.extractAssignedFunctions(node, src, filePath, packagePath, bindings, analysis)
		return
	case javaNodeClassDeclaration, nodeAbstractClassDeclaration:
		p.extractClassMethods(node, src, filePath, packagePath, "", bindings, analysis)
		return
	case nodeObjectLiteral:
		p.extractObjectMethods(node, src, filePath, packagePath, "", bindings, analysis)
		return
	case nodeArrowFunction, nodeFunctionExpression:
		// Every function the other cases do not declare, such as a callback or
		// a route handler, is a function of its own: it runs later, on its own
		// variables, so its calls must not join those around it.
		p.declareNodeFunction(node, src, filePath, packagePath, nodeAnonymousName(node), "", bindings, analysis)
		return
	case nodeAssignmentExpression:
		if fn := nodeAssignedFunction(node); fn != nil {
			if name, owner := nodeAssignmentTarget(node.ChildByFieldName("left"), src); name != "" {
				first := len(analysis.Functions)
				p.declareNodeFunction(fn, src, filePath, packagePath, name, owner, bindings, analysis)
				if first < len(analysis.Functions) && analysis.Functions[first].StartLine == int(fn.StartPoint().Row)+1 &&
					analysis.Functions[first].StartCol == int(fn.StartPoint().Column)+1 {
					analysis.Functions[first].nodePropertyOwner = nodePropertyOwner(node.ChildByFieldName("left"), src)
				}
				return
			}
		}
		if p.extractAssignedClass(node, src, filePath, packagePath, bindings, analysis) {
			return
		}
	}
	for i := 0; i < int(node.ChildCount()); i++ {
		p.extractDeclarations(node.Child(i), src, filePath, packagePath, bindings, analysis)
	}
}

// extractAssignedClass declares the methods of `module.exports = class Key {..}`
// and `exports.Key = class {..}`: the class's own name, else the name it is
// assigned to, owns them.
func (p *NodeParser) extractAssignedClass(node *sitter.Node, src []byte, filePath, packagePath string, bindings nodeBindings, analysis *FileAnalysis) bool {
	right := node.ChildByFieldName("right")
	if right == nil || right.Type() != nodeClassExpression {
		return false
	}
	bound, _ := nodeAssignmentTarget(node.ChildByFieldName("left"), src)
	if bound == "" && right.ChildByFieldName("name") == nil {
		return false
	}
	p.extractClassMethods(right, src, filePath, packagePath, bound, bindings, analysis)
	return true
}

// nodeAssignedFunction returns the function an assignment stores, looking
// through a chain such as `var sign = exports.sign = function (..) {..}`.
func nodeAssignedFunction(node *sitter.Node) *sitter.Node {
	for node != nil && node.Type() == nodeAssignmentExpression {
		node = node.ChildByFieldName("right")
	}
	if node == nil || (node.Type() != nodeArrowFunction && node.Type() != nodeFunctionExpression) {
		return nil
	}
	return node
}

// nodeAssignmentTarget names the function a CommonJS module declares by
// assignment: `exports.sign = function` and `module.exports.sign = function`
// declare sign, and `EC.prototype.sign = function` declares the sign method
// of EC. It returns no name for a target it cannot name, such as `a[i]`.
func nodeAssignmentTarget(left *sitter.Node, src []byte) (name, owner string) {
	if left == nil {
		return "", ""
	}
	switch left.Type() {
	case goNodeIdentifier:
		return left.Content(src), ""
	case nodeMemberExpression:
		object := left.ChildByFieldName("object")
		property := left.ChildByFieldName("property")
		if object == nil || property == nil {
			return "", ""
		}
		if class, ok := strings.CutSuffix(object.Content(src), ".prototype"); ok {
			owner = class[strings.LastIndex(class, ".")+1:]
		}
		return property.Content(src), owner
	}
	return "", ""
}

// moduleInitDecl collects the calls a module makes when it loads, its
// top-level statements, under the synthetic <module> declaration the Python
// parser also emits. A module that makes no such call gets none.
func (p *NodeParser) moduleInitDecl(root *sitter.Node, src []byte, filePath, packagePath, modulePath string, bindings nodeBindings) *FunctionDecl {
	locals := bindings.withModuleVariables(nil)
	var calls []FunctionCall
	moduleKey := FunctionID{Package: modulePath, Name: moduleInitMethodName}.String()
	p.withReadScope(moduleKey, nil, func() {
		calls = p.extractCalls(root, src, filePath, modulePath, "", bindings, locals)
	})
	implicit := nodeImplicitCalls(root, src, filePath, modulePath, bindings, locals)
	implicit = append(implicit, nodeCallbackReferences(root, src, filePath, modulePath, "", bindings, locals, nil)...)
	implicit = append(implicit, nodeModuleImportReferences(root, src, filePath, packagePath, modulePath)...)
	if len(calls) == 0 && len(implicit) == 0 {
		return nil
	}
	return &FunctionDecl{
		ID:            FunctionID{Package: modulePath, Name: moduleInitMethodName},
		FilePath:      filePath,
		StartLine:     int(root.StartPoint().Row) + 1,
		EndLine:       int(root.EndPoint().Row) + 1,
		StartCol:      int(root.StartPoint().Column) + 1,
		EndCol:        int(root.EndPoint().Column) + 1,
		OwnerType:     "module",
		OwnerName:     modulePath,
		FunctionType:  functionTypeModuleInit,
		Calls:         calls,
		ImplicitCalls: implicit,
	}
}

func (p *NodeParser) extractAssignedFunctions(node *sitter.Node, src []byte, filePath, packagePath string, bindings nodeBindings, analysis *FileAnalysis) {
	for i := 0; i < int(node.NamedChildCount()); i++ {
		declarator := node.NamedChild(i)
		if declarator.Type() != nodeVariableDeclarator {
			continue
		}
		name := declarator.ChildByFieldName("name")
		value := declarator.ChildByFieldName("value")
		if name == nil || value == nil {
			continue
		}
		if name.Type() != goNodeIdentifier {
			// `const { a } = f(() => ..)`: the value's functions are the
			// file's all the same.
			p.extractDeclarations(value, src, filePath, packagePath, bindings, analysis)
			continue
		}
		bound := name.Content(src)

		// A class or an object literal bound to a name carries methods written
		// exactly as a class declaration's are — `const H = class { run() {} }` and
		// `const o = { run() {} }`. The binding supplies the owner that the shape
		// itself does not name.
		switch value.Type() {
		case nodeClassExpression, javaNodeClassDeclaration:
			p.extractClassMethods(value, src, filePath, packagePath, bound, bindings, analysis)
			continue
		case nodeObjectLiteral:
			p.extractObjectMethods(value, src, filePath, packagePath, bound, bindings, analysis)
			continue
		}

		if fn := nodeAssignedFunction(value); fn != nil {
			p.declareNodeFunction(fn, src, filePath, packagePath, bound, "", bindings, analysis)
			continue
		}
		p.extractDeclarations(value, src, filePath, packagePath, bindings, analysis)
	}
}

// declareNodeFunction records a function expression under name, then the
// functions declared inside it.
func (p *NodeParser) declareNodeFunction(fn *sitter.Node, src []byte, filePath, packagePath, name, owner string, bindings nodeBindings, analysis *FileAnalysis) {
	if decl := p.parseNodeFunction(fn, src, filePath, packagePath, name, owner, bindings); decl != nil {
		analysis.Functions = append(analysis.Functions, *decl)
	}
	p.extractDeclarations(fn.ChildByFieldName("body"), src, filePath, packagePath, bindings, analysis)
}

// nodeAnonymousName names a function expression that nothing names by where
// it starts, as <anonymous>@12:5, which is unique within its module.
func nodeAnonymousName(fn *sitter.Node) string {
	return fmt.Sprintf("<anonymous>@%d:%d", fn.StartPoint().Row+1, fn.StartPoint().Column+1)
}

// extractObjectMethods declares the methods of an object literal: shorthand
// methods, which tree-sitter parses as the `method_definition` a class body
// uses, and properties whose value is a function, as in
// `module.exports = { sign: function (..) {..} }`. owner is the name the
// object is bound to, or empty for an object nothing names. Other property
// values are searched for declarations of their own.
func (p *NodeParser) extractObjectMethods(node *sitter.Node, src []byte, filePath, packagePath, owner string, bindings nodeBindings, analysis *FileAnalysis) {
	for i := 0; i < int(node.NamedChildCount()); i++ {
		member := node.NamedChild(i)
		switch member.Type() {
		case nodeMethodDefinition:
			p.declareNodeFunction(member, src, filePath, packagePath, "", owner, bindings, analysis)
		case "pair":
			key := member.ChildByFieldName("key")
			value := member.ChildByFieldName("value")
			if fn := nodeAssignedFunction(value); fn != nil && key != nil && key.Type() != "computed_property_name" {
				p.declareNodeFunction(fn, src, filePath, packagePath, unquoteNodeString(key.Content(src)), owner, bindings, analysis)
				continue
			}
			p.extractDeclarations(value, src, filePath, packagePath, bindings, analysis)
		default:
			p.extractDeclarations(member, src, filePath, packagePath, bindings, analysis)
		}
	}
}

// extractClassMethods walks a class body. fallbackOwner names a class that has
// no name of its own: `const Hasher = class { ... }` is a class_expression, so
// the owner comes from the binding, which is what a reader calls the type
// anyway.
func (p *NodeParser) extractClassMethods(node *sitter.Node, src []byte, filePath, packagePath, fallbackOwner string, bindings nodeBindings, analysis *FileAnalysis) {
	body := node.ChildByFieldName("body")
	if body == nil {
		return
	}
	owner := fallbackOwner
	if name := node.ChildByFieldName("name"); name != nil {
		owner = name.Content(src)
	}
	if owner == "" {
		return
	}
	first := len(analysis.Functions)
	defer stampNodeClassBases(analysis, first, owner, nodeClassBases(node, src))
	var fieldInit []*sitter.Node
	for i := 0; i < int(body.NamedChildCount()); i++ {
		member := body.NamedChild(i)
		switch member.Type() {
		case nodeMethodDefinition:
			if decl := p.parseNodeFunction(member, src, filePath, packagePath, "", owner, bindings); decl != nil {
				analysis.Functions = append(analysis.Functions, *decl)
			}
			// A callback or a function declared in the method is a function of
			// its own, as one in a top-level function is.
			p.extractDeclarations(member.ChildByFieldName("body"), src, filePath, packagePath, bindings, analysis)
		case nodeFieldDefinition, nodePublicFieldDefinition:
			if value := member.ChildByFieldName("value"); value != nil {
				fieldInit = append(fieldInit, value)
				p.extractDeclarations(value, src, filePath, packagePath, bindings, analysis)
			}
		}
	}
	if getters := p.values.nodeConstructorGetters(node, owner); len(getters) > 0 {
		for i := first; i < len(analysis.Functions); i++ {
			if getter, ok := getters[analysis.Functions[i].ID.Name]; ok && analysis.Functions[i].ID.Type == owner {
				analysis.Functions[i].ReturnSources = []SourceNode{getter}
			}
		}
	}
	p.appendClassInit(body, fieldInit, src, filePath, packagePath, owner, bindings, analysis)
	p.recordNodeSupertypes(node, src, packagePath, owner, first, analysis)
}

// appendClassInit emits ONE synthetic `<clinit>` for a class whose body holds a
// field with an initialiser, following the Java parser's precedent for the same
// problem: an initialiser runs during construction and belongs to no method the
// reader wrote, so it has no other function to be attributed to.
//
// The decl spans the whole class body deliberately: ContainingFunction picks the
// tightest span for a line, so every real method still wins and only calls that
// sit directly in initialiser position fall through to `<clinit>`.
//
// Calls are collected from the initialiser expressions ONLY, never from method
// bodies, which own their own.
func (p *NodeParser) appendClassInit(body *sitter.Node, inits []*sitter.Node, src []byte, filePath, packagePath, owner string, bindings nodeBindings, analysis *FileAnalysis) {
	if len(inits) == 0 {
		return
	}
	decl := &FunctionDecl{
		ID:           FunctionID{Package: packagePath, Type: owner, Name: clinitMethodName},
		FilePath:     filePath,
		StartLine:    int(body.StartPoint().Row) + 1,
		EndLine:      int(body.EndPoint().Row) + 1,
		StartCol:     int(body.StartPoint().Column) + 1,
		EndCol:       int(body.EndPoint().Column) + 1,
		OwnerType:    ownerTypeClass,
		OwnerName:    owner,
		FunctionType: javaFunctionTypeMethod,
	}
	own := make(map[string]bool)
	for _, init := range inits {
		collectNodeBindingNames(init, src, own)
	}
	locals := bindings.withModuleVariables(own)
	if p.file != nil {
		previous := p.scope
		p.scope = &nodeScope{own: own, shadowed: make(map[string]bool), enclosing: p.enclosingFunctionNames(body, src)}
		defer func() { p.scope = previous }()
	}
	p.withReadScope(decl.ID.String(), own, func() {
		for _, init := range inits {
			decl.Calls = append(decl.Calls, p.extractCalls(init, src, filePath, packagePath, owner, bindings, locals)...)
		}
	})
	decl.ModuleVars = bindings.moduleReceivers(decl.Calls, own)
	analysis.Functions = append(analysis.Functions, *decl)
}

func (p *NodeParser) parseNodeFunction(node *sitter.Node, src []byte, filePath, packagePath, fallbackName, owner string, imports nodeBindings) *FunctionDecl {
	name := fallbackName
	if nameNode := node.ChildByFieldName("name"); nameNode != nil {
		name = nameNode.Content(src)
	}
	if name == "" {
		return nil
	}
	params := node.ChildByFieldName("parameters")
	body := node.ChildByFieldName("body")
	if body == nil {
		return nil
	}
	decl := &FunctionDecl{
		ID:           FunctionID{Package: packagePath, Type: owner, Name: name},
		FilePath:     filePath,
		StartLine:    int(node.StartPoint().Row) + 1,
		EndLine:      int(node.EndPoint().Row) + 1,
		StartCol:     int(node.StartPoint().Column) + 1,
		EndCol:       int(node.EndPoint().Column) + 1,
		OwnerType:    "module",
		OwnerName:    packagePath,
		FunctionType: "function",
		Parameters:   nodeParameters(params, src),
		nodeNested:   nodeInsideFunction(node),
	}
	if owner != "" {
		decl.OwnerType = ownerTypeClass
		decl.OwnerName = owner
		decl.FunctionType = javaFunctionTypeMethod
	}
	p.renamedNodeFunction(decl)
	own := p.scopeLocalNames(node, src)
	locals := imports.withModuleVariables(own)
	previousScope := p.scope
	p.scope = p.scopeFor(params, body, own, src)
	defer func() { p.scope = previousScope }()
	p.withReadScope(decl.ID.String(), own, func() {
		// A default parameter value is evaluated by the function, on each
		// call that omits the argument: `auxRand = randomBytes(32)`.
		if params != nil {
			decl.Calls = p.extractCalls(params, src, filePath, packagePath, owner, imports, locals)
		}
		decl.Calls = append(decl.Calls, p.extractCalls(body, src, filePath, packagePath, owner, imports, locals)...)
	})
	decl.ImplicitCalls = nodeImplicitCalls(body, src, filePath, packagePath, imports, locals)
	decl.ImplicitCalls = append(decl.ImplicitCalls, nodeCallbackReferences(body, src, filePath, packagePath, owner, imports, locals, p.nodeBoundNames(node, own, src))...)
	decl.ModuleVars = imports.moduleReceivers(decl.Calls, own)
	if p.file != nil {
		if ref, ok := p.file.annotatedClass(node.ChildByFieldName("return_type"), src); ok {
			decl.nodeReturnClass = FunctionID{Package: ref.pkg, Type: ref.name}
		}
	}
	decl.ReturnSources = p.extractReturnSources(body, src, filePath, packagePath, owner, imports, locals)
	decl.localBindings = countLocalBindings(body, src, nodeLocalBinders)
	if owner != "" || !decl.nodeNested {
		// A function declared inside another one is keyed like a module
		// function, but no other function can call it by that name.
		decl.constructed = nodeReturnedObjects(body, src, packagePath, imports, locals)
	}
	return decl
}

// nodeInsideFunction reports whether node is nested in a function's body.
func nodeInsideFunction(node *sitter.Node) bool {
	for parent := node.Parent(); parent != nil; parent = parent.Parent() {
		switch parent.Type() {
		case nodeFunctionDeclaration, nodeGeneratorDeclaration, nodeArrowFunction, nodeFunctionExpression, nodeMethodDefinition:
			return true
		}
	}
	return false
}

// nodeReturnedObjects records the class each return of a function's own body
// instantiates with `new` (see returnedObjects). An arrow function's
// expression body is its one return.
func nodeReturnedObjects(body *sitter.Node, src []byte, packagePath string, imports nodeBindings, locals map[string]bool) returnedObjects {
	var objects returnedObjects
	note := func(expr *sitter.Node) {
		for expr != nil && expr.Type() == rustNodeParenthesizedExpression && expr.NamedChildCount() == 1 {
			expr = expr.NamedChild(0)
		}
		switch {
		case expr == nil || expr.Type() == nodeLiteralNull || expr.Type() == "undefined":
		case expr.Type() == nodeNewExpression:
			pkg, typeName, _, ok := nodeConstructorType(expr.ChildByFieldName("constructor"), src, packagePath, imports, locals)
			if !ok {
				objects.markOther()
				return
			}
			objects.addClass(pkg, typeName)
		default:
			objects.markOther()
		}
	}
	if body.Type() != "statement_block" {
		note(body)
		return objects
	}
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if n == nil || isNodeNestedScope(n.Type()) {
			return
		}
		if n.Type() == nodeReturnStatement {
			if n.NamedChildCount() > 0 {
				note(n.NamedChild(0))
			}
			return
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			walk(n.Child(i))
		}
	}
	walk(body)
	return objects
}

func (p *NodeParser) extractReturnSources(body *sitter.Node, src []byte, filePath, packagePath, owner string, imports nodeBindings, locals map[string]bool) []SourceNode {
	if body.Type() != "statement_block" {
		source, ok := p.nodeReturnSource(body, src, filePath, packagePath, owner, imports, locals)
		if p.flowReturns && p.values != nil {
			return p.nodeFlowReturn(body, sourceIf(source, ok))
		}
		if ok {
			return []SourceNode{source}
		}
		return nil
	}
	var sources []SourceNode
	p.walkNodeReturnSources(body, src, filePath, packagePath, owner, imports, locals, &sources)
	return sources
}

func (p *NodeParser) walkNodeReturnSources(node *sitter.Node, src []byte, filePath, packagePath, owner string, imports nodeBindings, locals map[string]bool, sources *[]SourceNode) {
	if node == nil {
		return
	}
	if isNodeNestedScope(node.Type()) {
		return
	}
	if node.Type() == nodeReturnStatement {
		if node.NamedChildCount() > 0 {
			source, ok := p.nodeReturnSource(node.NamedChild(0), src, filePath, packagePath, owner, imports, locals)
			if p.flowReturns && p.values != nil {
				*sources = append(*sources, p.nodeFlowReturn(node.NamedChild(0), sourceIf(source, ok))...)
			} else if ok {
				*sources = append(*sources, source)
			}
		}
		return
	}
	for i := 0; i < int(node.ChildCount()); i++ {
		p.walkNodeReturnSources(node.Child(i), src, filePath, packagePath, owner, imports, locals, sources)
	}
}

func (p *NodeParser) nodeReturnSource(expr *sitter.Node, src []byte, filePath, packagePath, owner string, imports nodeBindings, locals map[string]bool) (SourceNode, bool) {
	location := &SourceLocation{FilePath: filePath, Line: int(expr.StartPoint().Row) + 1}
	switch expr.Type() {
	case nodeCallExpression:
		call := p.parseNodeCall(expr, src, filePath, packagePath, owner, imports, locals)
		if call == nil {
			return SourceNode{}, false
		}
		callee := call.Callee
		callee.Name = fmt.Sprintf("%s#%d", callee.Name, len(call.Arguments))
		return SourceNode{Type: sourceNodeCallResult, CallTarget: &callee, Location: location}, true
	case nodeNewExpression:
		pkg, typeName, _, ok := nodeConstructorType(expr.ChildByFieldName("constructor"), src, packagePath, imports, locals)
		if !ok {
			return SourceNode{}, false
		}
		target := FunctionID{Package: pkg, Type: typeName, Name: fmt.Sprintf("%s#%d", constructorMethodName, len(nodeCallArguments(expr, src)))}
		return SourceNode{Type: sourceNodeCallResult, DeclaredType: qualifiedType(pkg, typeName), CallTarget: &target, Location: location}, true
	case goNodeIdentifier:
		return SourceNode{Type: sourceNodeVariable, Name: expr.Content(src), Location: location}, true
	case "string", "number", javaNodeBoolLiteralTrue, javaNodeBoolLiteralFalse, "null":
		return SourceNode{Type: sourceNodeValue, Value: expr.Content(src), Location: location}, true
	}
	return SourceNode{}, false
}

// sourceIf is source when ok, else nil.
func sourceIf(source SourceNode, ok bool) *SourceNode {
	if !ok {
		return nil
	}
	return &source
}

func nodeParameters(node *sitter.Node, src []byte) []FunctionParameter {
	if node == nil {
		return nil
	}
	params := make([]FunctionParameter, 0, node.NamedChildCount())
	for i := 0; i < int(node.NamedChildCount()); i++ {
		child := node.NamedChild(i)
		nameNode := child
		typeNode := (*sitter.Node)(nil)
		if child.Type() == "required_parameter" || child.Type() == "optional_parameter" {
			nameNode = child.ChildByFieldName("pattern")
			typeNode = child.ChildByFieldName("type")
		}
		if nameNode == nil {
			continue
		}
		param := FunctionParameter{Name: strings.TrimPrefix(nameNode.Content(src), "...")}
		if typeNode != nil {
			param.Type = strings.TrimPrefix(strings.TrimSpace(typeNode.Content(src)), ":")
		}
		params = append(params, param)
	}
	return params
}

// nodeNameSet is the union of the name sets it holds, read without merging
// them: the sets of enclosing scopes are shared by every function inside them.
type nodeNameSet []map[string]bool

func (s nodeNameSet) has(name string) bool {
	for _, names := range s {
		if names[name] {
			return true
		}
	}
	return false
}

// nodeScopeKey identifies a scope node within the tree of one file.
type nodeScopeKey struct {
	start, end uint32
	kind       string
}

// nodeScopeNames caches, per scope node of the file being parsed, the names
// the scope binds. Every function reads the names of all its enclosing
// scopes, so without it a bundle, which wraps thousands of functions in one
// IIFE, walks the IIFE body once per function.
type nodeScopeNames struct {
	locals    map[nodeScopeKey]map[string]bool
	enclosing map[nodeScopeKey]map[string]bool
}

func newNodeScopeNames() *nodeScopeNames {
	return &nodeScopeNames{
		locals:    make(map[nodeScopeKey]map[string]bool),
		enclosing: make(map[nodeScopeKey]map[string]bool),
	}
}

func cachedNodeScopeNames(cache map[nodeScopeKey]map[string]bool, scope *sitter.Node, collect func() map[string]bool) map[string]bool {
	key := nodeScopeKey{start: scope.StartByte(), end: scope.EndByte(), kind: scope.Type()}
	if names, ok := cache[key]; ok {
		return names
	}
	names := collect()
	cache[key] = names
	return names
}

// scopeLocalNames returns collectNodeLocalNames of a scope's parameters and
// body. The map is shared: callers must not write to it.
func (p *NodeParser) scopeLocalNames(scope *sitter.Node, src []byte) map[string]bool {
	collect := func() map[string]bool {
		return collectNodeLocalNames(scope.ChildByFieldName("parameters"), scope.ChildByFieldName("body"), src)
	}
	if p.names == nil {
		return collect()
	}
	return cachedNodeScopeNames(p.names.locals, scope, collect)
}

// nodeBoundNames returns the names a function and every function enclosing it
// bind (parameters, locals, destructured names): a callback argument with one
// of them is a value from some scope, not the module-level function it spells.
// own is the function's collectNodeLocalNames.
func (p *NodeParser) nodeBoundNames(fn *sitter.Node, own map[string]bool, src []byte) nodeNameSet {
	names := nodeNameSet{own}
	for scope := fn.Parent(); scope != nil; scope = scope.Parent() {
		if isNodeNestedScope(scope.Type()) && scope.Type() != javaNodeClassDeclaration && scope.Type() != nodeClassExpression {
			names = append(names, p.scopeLocalNames(scope, src))
			names = appendNodeSingleParameter(names, scope, src)
		}
	}
	return appendNodeSingleParameter(names, fn, src)
}

// appendNodeSingleParameter adds the names the unparenthesised parameter of an
// arrow function binds, which collectNodeLocalNames does not see.
func appendNodeSingleParameter(names nodeNameSet, fn *sitter.Node, src []byte) nodeNameSet {
	single := fn.ChildByFieldName("parameter")
	if single == nil {
		return names
	}
	bound := make(map[string]bool)
	collectNodePatternNames(single, src, bound)
	return append(names, bound)
}

func collectNodeLocalNames(params, body *sitter.Node, src []byte) map[string]bool {
	locals := make(map[string]bool)
	collectNodeBindingNames(params, src, locals)
	collectNodeBindingNames(body, src, locals)
	return locals
}

func collectNodeBindingNames(node *sitter.Node, src []byte, locals map[string]bool) {
	if node == nil {
		return
	}
	if collectNodeNestedBinding(node, src, locals) {
		return
	}
	switch node.Type() {
	case nodeVariableDeclarator:
		collectNodePatternNames(node.ChildByFieldName("name"), src, locals)
	case nodeForInStatement:
		collectNodePatternNames(node.ChildByFieldName("left"), src, locals)
	case "catch_clause":
		collectNodePatternNames(node.ChildByFieldName("parameter"), src, locals)
	case "required_parameter", "optional_parameter":
		collectNodePatternNames(node.ChildByFieldName("pattern"), src, locals)
	case goNodeIdentifier, nodeObjectPattern, "array_pattern", nodeAssignmentPattern, "rest_pattern":
		if parent := node.Parent(); parent != nil && (parent.Type() == "formal_parameters" ||
			parent.Type() == nodeArrowFunction && parent.ChildByFieldName("parameter") != nil && parent.ChildByFieldName("parameter").Equal(node)) {
			collectNodePatternNames(node, src, locals)
		}
	}
	for i := 0; i < int(node.ChildCount()); i++ {
		collectNodeBindingNames(node.Child(i), src, locals)
	}
}

// collectNodePatternNames records the names a binding pattern introduces: a
// plain name, or the names inside a destructuring pattern (`{a, b: c}`,
// `[x, ...rest]`, `{d = 1}`), without the default values it reads.
func collectNodePatternNames(node *sitter.Node, src []byte, locals map[string]bool) {
	if node == nil {
		return
	}
	switch node.Type() {
	case goNodeIdentifier, nodeShorthandPattern:
		locals[node.Content(src)] = true
	case nodePairPattern:
		collectNodePatternNames(node.ChildByFieldName("value"), src, locals)
	case nodeAssignmentPattern, "object_assignment_pattern":
		collectNodePatternNames(node.ChildByFieldName("left"), src, locals)
	case nodeObjectPattern, "array_pattern", "rest_pattern":
		for i := 0; i < int(node.NamedChildCount()); i++ {
			collectNodePatternNames(node.NamedChild(i), src, locals)
		}
	}
}

func collectNodeNestedBinding(node *sitter.Node, src []byte, locals map[string]bool) bool {
	if !isNodeNestedScope(node.Type()) {
		return false
	}
	switch node.Type() {
	case nodeFunctionDeclaration, nodeGeneratorDeclaration, javaNodeClassDeclaration, nodeAbstractClassDeclaration:
		if name := node.ChildByFieldName("name"); name != nil {
			locals[name.Content(src)] = true
		}
		return true
	}
	return true
}

func isNodeNestedScope(nodeType string) bool {
	switch nodeType {
	case nodeFunctionDeclaration, nodeGeneratorDeclaration, nodeArrowFunction, nodeFunctionExpression, nodeMethodDefinition, javaNodeClassDeclaration, nodeAbstractClassDeclaration, nodeClassExpression:
		return true
	default:
		return false
	}
}

func (p *NodeParser) extractCalls(body *sitter.Node, src []byte, filePath, packagePath, owner string, imports nodeBindings, locals map[string]bool) []FunctionCall {
	var calls []FunctionCall
	p.walkNodeCalls(body, src, filePath, packagePath, owner, imports, locals, &calls)
	return calls
}

func (p *NodeParser) walkNodeCalls(node *sitter.Node, src []byte, filePath, packagePath, owner string, imports nodeBindings, locals map[string]bool, calls *[]FunctionCall) {
	if node == nil {
		return
	}
	if isNodeNestedScope(node.Type()) {
		return
	}
	var call *FunctionCall
	switch node.Type() {
	case nodeCallExpression:
		call = p.parseNodeCall(node, src, filePath, packagePath, owner, imports, locals)
	case nodeNewExpression:
		call = parseNodeNew(node, src, filePath, imports, locals)
		if call == nil {
			call = p.parseHeldModuleNew(node, src, filePath)
		}
	}
	if call != nil {
		call.ArgumentSources = p.nodeArgumentSources(node, len(call.Arguments))
		p.anchors.set(call, node)
		*calls = append(*calls, *call)
	}
	p.recordNodePropertyRead(node, src, filePath, packagePath, owner, imports, locals)
	for i := 0; i < int(node.ChildCount()); i++ {
		p.walkNodeCalls(node.Child(i), src, filePath, packagePath, owner, imports, locals, calls)
	}
}

func (p *NodeParser) parseNodeCall(node *sitter.Node, src []byte, filePath, packagePath, owner string, imports nodeBindings, locals map[string]bool) *FunctionCall {
	function := node.ChildByFieldName("function")
	if function == nil {
		return nil
	}
	line := int(node.StartPoint().Row) + 1
	call := &FunctionCall{
		Raw:       function.Content(src),
		FilePath:  filePath,
		Line:      line,
		StartCol:  int(node.StartPoint().Column) + 1,
		EndCol:    int(node.EndPoint().Column) + 1,
		EndLine:   int(node.EndPoint().Row) + 1,
		Arguments: nodeCallArguments(node, src),
	}
	call.ChainID, call.AssignedVar = nodeCallChainContext(node, src)

	function = unwrapNodeCallee(function)
	switch function.Type() {
	case goNodeIdentifier:
		name := function.Content(src)
		if name == "require" {
			return nil
		}
		call.Callee = FunctionID{Package: packagePath, Name: name}
		binding, ok := imports.lookup(locals, name)
		if !ok {
			var held nodeHeldModule
			held, ok = p.receiverModuleBinding(function)
			ok = ok && !held.pending
			binding = held.binding
		}
		if ok {
			_, last := binding.qualify()
			call.nodeModuleValue = last == ""
			pkg, last := binding.qualifyValue()
			call.Callee = FunctionID{Package: pkg, Name: last}
		}
		return call
	case nodeMemberExpression:
		return p.parseNodeMemberCall(call, function, src, packagePath, owner, imports, locals)
	case nodeSubscriptExpression:
		// `hash['sha256'](..)` calls the member `hash.sha256(..)` does; any
		// other index names no member.
		object, name, ok := nodeReadMember(function, src)
		if !ok {
			return nil
		}
		return p.resolveNodeMember(call, object, name, src, packagePath, owner, imports, locals)
	case nodeCallExpression:
		// `require('m')(..)` calls the module itself, as `const f =
		// require('m'); f(..)` does.
		binding, ok := p.requireReceiver(function, src)
		if !ok {
			return nil
		}
		call.nodeModuleValue = true
		pkg, last := binding.qualifyValue()
		call.Callee = FunctionID{Package: pkg, Name: last}
		return call
	default:
		return nil
	}
}

// parseNodeMemberCall completes a call whose callee is `<object>.<name>`. The
// call binds through its receiver or not at all: an import, `this` in a class
// and a typed value name the target, while a chained or unresolved receiver
// leaves the callee unbound (nodeUnboundMember) so it never reaches a
// same-named module function.
func (p *NodeParser) parseNodeMemberCall(call *FunctionCall, function *sitter.Node, src []byte, packagePath, owner string, imports nodeBindings, locals map[string]bool) *FunctionCall {
	object := function.ChildByFieldName("object")
	property := function.ChildByFieldName("property")
	if object == nil || property == nil {
		return nil
	}
	return p.resolveNodeMember(call, object, property.Content(src), src, packagePath, owner, imports, locals)
}

// resolveNodeMember keys call, the use of `<object>.<name>`, as
// parseNodeMemberCall describes. A property read goes through it too, so a
// read is keyed exactly as a call of the property would be.
func (p *NodeParser) resolveNodeMember(call *FunctionCall, object *sitter.Node, name string, src []byte, packagePath, owner string, imports nodeBindings, locals map[string]bool) *FunctionCall {
	objectText := nodeDottedText(object, src)
	call.Callee = FunctionID{Package: packagePath, Name: name}
	if iface, ok := nodeWebCryptoCallInterface(object, src, name, p.webCryptoScope(imports, locals)); ok {
		// Every spelling reaches the one WebCrypto object, so the interface is
		// the receiver identity that ties a function's calls on it together
		// (generateKey, then encrypt), as a variable name does for `subtle.x()`.
		call.Callee = FunctionID{Type: iface, Name: name}
		call.ReceiverVar = iface
		return call
	}
	first, suffix := splitNodeMemberObject(objectText)
	binding, importedObject := imports.lookup(locals, first)
	required, requiredObject := p.requireReceiver(object, src)
	switch {
	case requiredObject:
		call.Callee.Package, _ = required.qualify("", name)
		importedObject = true
	case object.Type() != nodeCallExpression && importedObject:
		call.Callee.Package, _ = binding.qualify(suffix, name)
		p.markImportedInstance(call, binding, first, suffix)
	case object.Type() == "this" && owner != "":
		call.Callee.Type = owner
	case object.Type() == goNodeIdentifier && locals[objectText]:
		call.ReceiverVar = objectText
		if p.objectMethodReceiver(objectText, name) {
			call.Callee.Type = objectText
		}
	case nodeThisField(object, src) != "":
		// A field of this holds what the function last assigned it
		// (`this._dh = createECDH(c); this._dh.generateKeys()`).
		call.ReceiverVar = nodeThisField(object, src)
	case object.Type() == goNodeIdentifier && p.scope != nil && p.scope.enclosing.has(objectText):
		// A name a function around this one declares, which this one
		// captures: `const ecdh = createECDH(c); return { k() { return
		// ecdh.computeSecret(p) } }`. Its value is what that function
		// assigned it.
		call.ReceiverVar = objectText
	}
	p.typeNodeReceiver(call, object, src, owner, importedObject)
	if !importedObject && call.Callee.Type == "" && object.Type() == nodeNewExpression {
		call.nodeNewOf = p.parseNodeNewCall(object, src, imports, locals)
	}
	if !importedObject && call.Callee.Type == "" && call.nodeReturnOf == (FunctionID{}) && p.heldModuleReceiver(call, object, name) {
		importedObject, call.ReceiverVar = true, ""
	}
	boundByImport := requiredObject || (object.Type() != nodeCallExpression && importedObject)
	call.nodeUnboundMember = !boundByImport && call.Callee.Type == ""
	if !importedObject && call.Callee.Type == "" && call.nodeReturnOf == (FunctionID{}) {
		call.CandidateModules = p.nodeMergedModules(nodeMemberChainHead(object))
	}
	return call
}

// nodeMemberChainHead is the expression a member chain starts at, through
// member reads, string-literal indexes and calls: `H` for `H.sha256`,
// `H.sha256.create()` and `H['sha3'].keccak_256`. An expression that is not a
// chain is its own head.
func nodeMemberChainHead(node *sitter.Node) *sitter.Node {
	for node != nil {
		var next *sitter.Node
		switch node.Type() {
		case nodeMemberExpression, nodeSubscriptExpression:
			next = node.ChildByFieldName("object")
		case nodeCallExpression:
			next = node.ChildByFieldName("function")
			if next != nil {
				next = unwrapNodeCallee(next)
			}
		}
		if next == nil {
			return node
		}
		node = next
	}
	return nil
}

// heldModuleReceiver keys a member call on a module binding the file holds
// through its own declarations (receiverModuleBinding): `s.f()` after `const
// s = sodium` calls the module's f. A promise of a module answers its own
// then, catch and finally.
func (p *NodeParser) heldModuleReceiver(call *FunctionCall, object *sitter.Node, name string) bool {
	held, ok := p.receiverModuleBinding(object)
	if !ok || held.pending && nodePromiseMethods[name] {
		return false
	}
	call.Callee.Package, _ = held.binding.qualify("", name)
	return true
}

// requireReceiver reads a receiver written as `require('m')`, bare or wrapped
// in an import interop helper, as the module it loads: the module resolves
// exactly as the binding of `const m = require('m')` does.
func (p *NodeParser) requireReceiver(object *sitter.Node, src []byte) (nodeBinding, bool) {
	if p.file == nil || object.Type() != nodeCallExpression {
		return nodeBinding{}, false
	}
	binding, ok := nodeRequireBinding(object, src)
	if !ok || binding.member != "" {
		return nodeBinding{}, false
	}
	if resolved, relative := resolveNodeRelativeModule(p.file.filePath, p.file.pkgPath, binding.module); relative {
		binding.module = resolved
	}
	return binding, true
}

// unwrapNodeCallee sees through the parentheses and comma operator that
// compiled output wraps around a callee: tsc emits `(0, ns.fn)(..)` for a
// call to a named import so that `this` is not bound to the namespace.
func unwrapNodeCallee(function *sitter.Node) *sitter.Node {
	for {
		switch function.Type() {
		case "parenthesized_expression", "sequence_expression":
			if function.NamedChildCount() == 0 {
				return function
			}
			function = function.NamedChild(int(function.NamedChildCount()) - 1)
		default:
			return function
		}
	}
}

// parseNodeNew records `new C(..)` as a call to C's constructor when C is
// reached through an import. That is what lets `const ec = new EC(curve)`
// type ec from the contract for elliptic.ec.<init>. A class of the module's
// own is left out: its constructor is a method named `constructor`, which a
// <init> target would never reach.
func parseNodeNew(node *sitter.Node, src []byte, filePath string, imports nodeBindings, locals map[string]bool) *FunctionCall {
	constructor := node.ChildByFieldName("constructor")
	pkg, typeName, imported, ok := nodeConstructorType(constructor, src, "", imports, locals)
	if !ok || !imported {
		return nil
	}
	return nodeConstructionCall(node, constructor, src, filePath, pkg, typeName)
}

// parseNodeNewCall is the constructor call a `new` expression records, as
// walkNodeCalls finds it, or nil.
func (p *NodeParser) parseNodeNewCall(node *sitter.Node, src []byte, imports nodeBindings, locals map[string]bool) *FunctionCall {
	if call := parseNodeNew(node, src, "", imports, locals); call != nil {
		return call
	}
	return p.parseHeldModuleNew(node, src, "")
}

// nodeConstructionCall is the call to typeName's constructor in pkg that a
// `new` expression makes.
func nodeConstructionCall(node, constructor *sitter.Node, src []byte, filePath, pkg, typeName string) *FunctionCall {
	call := &FunctionCall{
		Callee:    FunctionID{Package: pkg, Type: typeName, Name: constructorMethodName},
		Raw:       "new " + constructor.Content(src),
		FilePath:  filePath,
		Line:      int(node.StartPoint().Row) + 1,
		StartCol:  int(node.StartPoint().Column) + 1,
		EndCol:    int(node.EndPoint().Column) + 1,
		EndLine:   int(node.EndPoint().Row) + 1,
		Arguments: nodeCallArguments(node, src),
	}
	call.ChainID, call.AssignedVar = nodeCallChainContext(node, src)
	return call
}

// parseHeldModuleNew records `new C(..)` as parseNodeNew does when C is, or
// is a member of, a module binding the file holds (receiverModuleBinding).
func (p *NodeParser) parseHeldModuleNew(node *sitter.Node, src []byte, filePath string) *FunctionCall {
	constructor := node.ChildByFieldName("constructor")
	if constructor == nil {
		return nil
	}
	held, ok := p.receiverModuleBinding(unwrapNodeCallee(constructor))
	if !ok || held.pending || isNodeRelativeSpecifier(held.binding.module) {
		return nil
	}
	pkg, typeName := held.binding.qualifyValue()
	return nodeConstructionCall(node, constructor, src, filePath, pkg, typeName)
}

// nodeConstructorType names the class a `new` expression constructs. A class
// reached through an import is qualified by its module path. A bare name that
// no import binds is a class of packagePath, and imported reports false.
func nodeConstructorType(constructor *sitter.Node, src []byte, packagePath string, imports nodeBindings, locals map[string]bool) (pkg, typeName string, imported, ok bool) {
	if constructor == nil {
		return "", "", false, false
	}
	constructor = unwrapNodeCallee(constructor)
	if binding, ok := nodeRequireBinding(constructor, src); ok {
		// `new (require('m'))()` and `new (require('m').K)()`. A relative
		// specifier names a project module, whose path this function cannot
		// resolve, so it stays out as before.
		if isNodeRelativeSpecifier(binding.module) {
			return "", "", false, false
		}
		pkg, typeName = binding.qualifyValue()
		return pkg, typeName, true, true
	}
	switch constructor.Type() {
	case goNodeIdentifier:
		name := constructor.Content(src)
		binding, bound := imports.lookup(locals, name)
		if !bound {
			return packagePath, name, false, true
		}
		pkg, typeName = binding.qualifyValue()
		return pkg, typeName, true, true
	case nodeMemberExpression:
		object := constructor.ChildByFieldName("object")
		property := constructor.ChildByFieldName("property")
		if object == nil || property == nil {
			return "", "", false, false
		}
		first, suffix := splitNodeMemberObject(object.Content(src))
		binding, bound := imports.lookup(locals, first)
		if !bound {
			return "", "", false, false
		}
		pkg, typeName = binding.qualifyValue(suffix, property.Content(src))
		return pkg, typeName, true, true
	}
	return "", "", false, false
}

func nodeCallArguments(node *sitter.Node, src []byte) []string {
	arguments := node.ChildByFieldName("arguments")
	if arguments == nil {
		return nil
	}
	args := parseArgumentsFromDelimitedContent(arguments.Content(src))
	for i, arg := range args {
		if literal, ok := canonicalNodeStringLiteral(arg); ok {
			args[i] = literal
		}
	}
	return args
}

// nodeDottedText is the text of a member chain with each string-literal
// index written as the property it names, `acme['mode'].CTR` as
// `acme.mode.CTR`, so it resolves as the dotted spelling does. A chain with no
// such index is its text as written.
func nodeDottedText(node *sitter.Node, src []byte) string {
	if !nodeChainHasStringIndex(node) {
		return node.Content(src)
	}
	switch node.Type() {
	case nodeMemberExpression:
		object, property := node.ChildByFieldName("object"), node.ChildByFieldName("property")
		if object != nil && property != nil && node.ChildByFieldName("optional_chain") == nil {
			return nodeDottedText(object, src) + "." + property.Content(src)
		}
	case nodeSubscriptExpression:
		if object, name, ok := nodeReadMember(node, src); ok && node.ChildByFieldName("optional_chain") == nil {
			return nodeDottedText(object, src) + "." + name
		}
	}
	return node.Content(src)
}

// nodeChainHasStringIndex reports whether a member chain reads a member
// through a string-literal index anywhere along it.
func nodeChainHasStringIndex(node *sitter.Node) bool {
	for node != nil {
		switch node.Type() {
		case nodeSubscriptExpression:
			if index := node.ChildByFieldName("index"); index != nil && index.Type() == nodeStringNode {
				return true
			}
		case nodeMemberExpression:
		default:
			return false
		}
		node = node.ChildByFieldName("object")
	}
	return false
}

func splitNodeMemberObject(object string) (first, suffix string) {
	if dot := strings.Index(object, "."); dot > 0 {
		return object[:dot], object[dot+1:]
	}
	return object, ""
}

func nodeCallChainContext(node *sitter.Node, src []byte) (chainID, assignedVar string) {
	root := nodeChainRoot(node)
	if !sameSyntaxNode(root, node) {
		return fmt.Sprintf("%d", root.StartByte()), ""
	}
	function := node.ChildByFieldName("function")
	if function != nil && isNodeNamedMember(function) {
		object := function.ChildByFieldName("object")
		if object != nil && object.Type() == nodeCallExpression {
			chainID = fmt.Sprintf("%d", root.StartByte())
		}
	}
	value := nodeFallbackValue(nodeResolvedValue(root))
	if assignedVar = assignedVarFromParent(value, src); assignedVar == "" {
		assignedVar = nodeThisFieldAssigned(value, src)
	}
	return chainID, assignedVar
}

// nodeFallbackValue climbs from a value written as the fallback of `||` or
// `??` (`const iv = opts.iv || randomBytes(16)`) to the whole expression,
// which a variable bound to it holds whenever the first operand is unset.
func nodeFallbackValue(value *sitter.Node) *sitter.Node {
	for {
		parent := value.Parent()
		if parent == nil || parent.Type() != "binary_expression" || !sameSyntaxNode(parent.ChildByFieldName("right"), value) {
			return value
		}
		if op := parent.ChildByFieldName("operator"); op == nil || op.Type() != "||" && op.Type() != "??" {
			return value
		}
		value = nodeResolvedValue(parent)
	}
}

// nodeThisFieldAssigned names the field `this.<name> = <value>` assigns value
// to, as `this.<name>`: the receiver a later `this.<name>.m()` reads.
func nodeThisFieldAssigned(value *sitter.Node, src []byte) string {
	parent := value.Parent()
	if parent == nil || parent.Type() != nodeAssignmentExpression || !sameSyntaxNode(parent.ChildByFieldName("right"), value) {
		return ""
	}
	return nodeThisField(parent.ChildByFieldName("left"), src)
}

// nodeThisField spells `this.<name>` as written, "" for anything else.
func nodeThisField(node *sitter.Node, src []byte) string {
	if node == nil || node.Type() != nodeMemberExpression {
		return ""
	}
	object, property := node.ChildByFieldName("object"), node.ChildByFieldName("property")
	if object == nil || property == nil || object.Type() != nodeThisNode || property.Type() != nodePropertyIdentifier {
		return ""
	}
	return nodeThisNode + "." + property.Content(src)
}

// nodeResolvedValue climbs from a call to the expression whose value the
// surrounding declarator or assignment binds. `await` and parentheses do not
// change which object a variable holds: `const key = await ec.genKeyPair()`
// binds the resolved KeyPair, so the call stays the variable's producer.
func nodeResolvedValue(node *sitter.Node) *sitter.Node {
	for {
		parent := node.Parent()
		if parent == nil || (parent.Type() != "await_expression" && parent.Type() != javaNodeParenthesizedExpr) {
			return node
		}
		node = parent
	}
}

func nodeChainRoot(node *sitter.Node) *sitter.Node {
	root := node
	for {
		member := root.Parent()
		if member == nil || !isNodeNamedMember(member) || !sameSyntaxNode(member.ChildByFieldName("object"), root) {
			break
		}
		call := member.Parent()
		if call == nil || call.Type() != nodeCallExpression || !sameSyntaxNode(call.ChildByFieldName("function"), member) {
			break
		}
		root = call
	}
	return root
}

// isNodeNamedMember reports a member expression, `o.name`, or a subscript
// by a string literal, `o['name']`, which a call keys as the member.
func isNodeNamedMember(node *sitter.Node) bool {
	switch node.Type() {
	case nodeMemberExpression:
		return true
	case nodeSubscriptExpression:
		index := node.ChildByFieldName("index")
		return index != nil && index.Type() == nodeStringNode
	}
	return false
}

func sameSyntaxNode(a, b *sitter.Node) bool {
	return a != nil && b != nil && a.Type() == b.Type() && a.StartByte() == b.StartByte() && a.EndByte() == b.EndByte()
}

// stampNodeClassBases gives every declaration of the class, appended from
// index first on, its extends clause, so dispatch can resolve a this-call to an
// inherited method.
func stampNodeClassBases(analysis *FileAnalysis, first int, owner string, bases []string) {
	if len(bases) == 0 {
		return
	}
	for i := first; i < len(analysis.Functions); i++ {
		if analysis.Functions[i].ID.Type == owner {
			analysis.Functions[i].OwnerBases = bases
		}
	}
}

// nodeClassBases returns the simple names a class's heritage clause names:
// the JavaScript `extends Base` expression, and TypeScript's extends and
// implements clauses. A qualified `mod.Base` contributes its last segment.
func nodeClassBases(class *sitter.Node, src []byte) []string {
	var bases []string
	var collect func(n *sitter.Node)
	collect = func(n *sitter.Node) {
		switch n.Type() {
		case "identifier", "type_identifier", "member_expression", nodeNestedTypeIdentifier:
			name := strings.TrimSpace(stripGenericSuffix(n.Content(src)))
			if dot := strings.LastIndex(name, "."); dot >= 0 {
				name = name[dot+1:]
			}
			if name != "" {
				bases = append(bases, name)
			}
		case "generic_type":
			if n.NamedChildCount() > 0 {
				collect(n.NamedChild(0))
			}
		case nodeClassHeritage, "extends_clause", "implements_clause":
			for i := 0; i < int(n.NamedChildCount()); i++ {
				collect(n.NamedChild(i))
			}
		}
	}
	for i := 0; i < int(class.NamedChildCount()); i++ {
		if child := class.NamedChild(i); child.Type() == nodeClassHeritage {
			collect(child)
		}
	}
	return bases
}
