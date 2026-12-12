// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

const (
	nodeSpreadElement   = "spread_element"
	nodeStatementBlock  = "statement_block"
	nodeImportSpecifier = "import_specifier"
	nodeNamespaceImport = "namespace_import"
	nodeAwaitExpression = "await_expression"
	nodeDefaultExport   = "default"
	nodeProgram         = "program"
	nodeFieldKey        = "key"
	nodeFieldName       = "name"
	nodeClassBody       = "class_body"
	nodeObjectFreeze    = "Object.freeze"
	nodeLiteralFalse    = "false"
	nodeLiteralNull     = "null"
	nodeLiteralTrue     = "true"

	// nodeShapeDepth bounds how many calls, bindings and modules one shape follows.
	nodeShapeDepth = 16
)

// NodeShapes resolves which members an exported value has, following calls,
// spreads and imports across the modules of one package. A shape that depends
// on something only known at run time is reported as unknown, not guessed.
type NodeShapes struct {
	parser  *NodeParser
	modules map[string]*nodeShapeModule
	// exports remembers what exportValue answered; see node_export_memo.go.
	exports nodeExportMemo
	// sites holds the call sites the value flow recorded, nil outside it;
	// see node_value_params.go.
	sites *nodeCallSites
	// foreign holds, by the file of a module and member name, what other
	// modules assign to that member of what it exports (indexForeignWrites).
	foreign map[string]map[string][]nodeForeignWrite
	// names remembers exportedNames' answers by file.
	names map[string][]string
}

// exportedNames lists, sorted, the names file exports (nodeExportedNames),
// read once per file.
func (s *NodeShapes) exportedNames(file string) []string {
	if names, ok := s.names[file]; ok {
		return names
	}
	if s.names == nil {
		s.names = make(map[string][]string)
	}
	names := slices.Sorted(maps.Keys(nodeExportedNames(file, map[string]bool{}, 0)))
	s.names[file] = names
	return names
}

// nodeForeignWrite is the value one module assigns to a member of another
// module's exports.
type nodeForeignWrite struct {
	m     *nodeShapeModule
	value *sitter.Node
}

// nodeForeignWriteCap bounds the writes indexed for one member.
const nodeForeignWriteCap = 16

// indexForeignWrites indexes, over the modules files, each assignment
// `x.name = value` whose x is a module-level name bound to the require of a
// relative module: the member name of what that module exports holds value.
func (s *NodeShapes) indexForeignWrites(files []string) {
	s.foreign = make(map[string]map[string][]nodeForeignWrite)
	for _, file := range files {
		m := s.module(file)
		if m == nil {
			continue
		}
		required := make(map[string]string)
		m.walk(func(n *sitter.Node) {
			if n.Type() != nodeAssignmentExpression {
				return
			}
			left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
			if left == nil || right == nil || left.Type() != nodeMemberExpression {
				return
			}
			object, property := left.ChildByFieldName("object"), left.ChildByFieldName("property")
			if object == nil || property == nil || object.Type() != goNodeIdentifier || property.Type() != nodePropertyIdentifier {
				return
			}
			base := object.Content(m.src)
			target, seen := required[base]
			if !seen {
				if decl := nodeShapeDeclaration(m.root, base, m.src); decl != nil {
					if spec := nodeRequireSource(decl, m.src); isNodeRelativeSpecifier(spec) {
						if tm := s.relative(m, spec); tm != nil {
							target = filepath.Clean(tm.path)
						}
					}
				}
				required[base] = target
			}
			if target == "" || target == filepath.Clean(m.path) {
				return
			}
			byName := s.foreign[target]
			if byName == nil {
				byName = make(map[string][]nodeForeignWrite)
				s.foreign[target] = byName
			}
			name := property.Content(m.src)
			if len(byName[name]) < nodeForeignWriteCap {
				byName[name] = append(byName[name], nodeForeignWrite{m: m, value: right})
			}
		})
	}
}

type nodeShapeModule struct {
	path string
	src  []byte
	tree *sitter.Tree
	root *sitter.Node
	// assigned is built on first use; see assignments.
	assigned *nodeAssignments
	// walks counts the walks of the whole tree, which tests bound.
	walks int
	// statements is built on first use; see topLevel.
	statements []*sitter.Node
	// thisAssigned and inherits are built on first use; see thisAssignments
	// and inherited (node_value_shapes.go).
	thisAssigned map[uint32]map[string]*sitter.Node
	// thisAssignedAll lists every value per field; see thisAssignmentsOf.
	thisAssignedAll map[uint32]map[string][]*sitter.Node
	inherits        map[string][]*sitter.Node
	// held lists, per class, the plain functions its fields hold; see
	// heldFunctions.
	held map[uint32][]*sitter.Node
	// returned lists, per function body, what its return statements
	// return; see returnedValues.
	returned map[uint32][]*sitter.Node
	// declared, programDeclared and imported are built on first use; see
	// declarations and imports (node_value_shapes.go).
	declared        map[uint32]map[string]nodeShapeDecl
	programDeclared map[string]nodeShapeDecl
	imported        map[string]nodeShapeImport
	// params is built on first use; see parameters (node_value_shapes.go).
	params map[uint32]map[string]bool
	// getterValues and defined are built on first use; see getters and
	// definedMembers (node_export_getters.go).
	getterValues map[string]*sitter.Node
	// invokedGetterValues holds the exports whose getter is computed; see
	// invokedGetters.
	invokedGetterValues map[string]*sitter.Node
	defined             map[string]map[string]*sitter.Node
	// dirGetter is built on first use; see directoryGetter
	// (node_directory_getters.go).
	dirGetter *nodeDirectoryGetter
	// Rebindings and field writes are indexed together on first use;
	// see assignedValues and factoryField (node_value_shapes.go).
	rebound       map[nodeScopedName][]*sitter.Node
	factoryWrites map[uint32][]*sitter.Node
	// elements is built on first use; see elementWrites
	// (node_value_params.go).
	elements map[string][]nodeElementWrite
	// mixins is built on first use; see mixinCalls (node_value_mixins.go).
	mixins map[string][]*sitter.Node
	// functionKeyWrites caches writesFunctionsByKey: 0 unknown, 1 yes, -1 no.
	functionKeyWrites int8
	// namesOf caches valueNames by the span of the value's node.
	namesOf map[[2]uint32][]string
}

// topLevel lists the module's top-level statements. Reading the i-th child
// of a node costs i steps, so a loop over the children of a bundle's program
// by index is quadratic; every export lookup reads this list instead.
func (m *nodeShapeModule) topLevel() []*sitter.Node {
	if m.statements == nil {
		count := int(m.root.NamedChildCount())
		m.statements = make([]*sitter.Node, 0, count)
		cursor := sitter.NewTreeCursor(m.root)
		defer cursor.Close()
		if cursor.GoToFirstChild() {
			for {
				if node := cursor.CurrentNode(); node.IsNamed() {
					m.statements = append(m.statements, node)
				}
				if !cursor.GoToNextSibling() {
					break
				}
			}
		}
	}
	return m.statements
}

// nodeAssignments is what Definition reads from a module on every call, kept
// so that a bundle with thousands of calls into itself is walked once, not
// once per call: the names bound to the exports object, and the assignments
// to each target that contains a dot (`exports.a.b = v`, `Name.prototype.m = v`).
type nodeAssignments struct {
	aliases  map[string]bool
	byTarget map[string]*nodeTargetAssignments
	// members lists, by the prefix up to a target's last dot, the member
	// names assigned under it, sorted; built on first use (memberNamesUnder).
	members map[string][]string
}

// memberNamesUnder lists the names assigned as `<prefix><name>`, sorted, the
// prototype left out.
func (a *nodeAssignments) memberNamesUnder(prefix string) []string {
	if a.members == nil {
		a.members = make(map[string][]string)
		for _, target := range slices.Sorted(maps.Keys(a.byTarget)) {
			dot := strings.LastIndex(target, ".")
			if dot < 0 {
				continue
			}
			rest := target[dot+1:]
			if rest == "" || strings.ContainsAny(rest, "[(") || rest == nodePrototypeMember {
				continue
			}
			a.members[target[:dot+1]] = append(a.members[target[:dot+1]], rest)
		}
	}
	return a.members[prefix]
}

// nodeTargetAssignments holds the first assignment to one target and the first
// that is not a `void 0` forward declaration. The orders are positions in a
// walk of the tree, so a lookup that tries several targets still picks the
// one assigned first.
type nodeTargetAssignments struct {
	first, defined           *sitter.Node
	firstOrder, definedOrder int
}

// walk visits the whole tree of the module.
func (m *nodeShapeModule) walk(visit func(*sitter.Node)) {
	m.walks++
	nodeWalk(m.root, visit)
}

// assignments indexes the module's export aliases and assignments on first use.
func (m *nodeShapeModule) assignments() *nodeAssignments {
	if m.assigned != nil {
		return m.assigned
	}
	a := &nodeAssignments{aliases: make(map[string]bool), byTarget: make(map[string]*nodeTargetAssignments)}
	order := 0
	m.walk(func(n *sitter.Node) {
		nodeExportAlias(n, m.src, a.aliases)
		if n.Type() != nodeAssignmentExpression {
			return
		}
		left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
		if left == nil || right == nil {
			return
		}
		target := left.Content(m.src)
		if !strings.Contains(target, ".") {
			return // every target looked up is `base.member`
		}
		order++
		t := a.byTarget[target]
		if t == nil {
			t = &nodeTargetAssignments{first: right, firstOrder: order}
			a.byTarget[target] = t
		}
		if t.defined == nil && !nodeForwardDeclaration(right, m.src) {
			t.defined, t.definedOrder = right, order
		}
	})
	m.assigned = a
	return a
}

type nodeShape struct {
	keys map[string]bool
	open bool
}

// NewNodeShapes returns an empty resolver; Close releases its parse trees.
func NewNodeShapes() *NodeShapes {
	return &NodeShapes{parser: NewNodeParser(), modules: make(map[string]*nodeShapeModule)}
}

// Close releases the parse trees. A module that could not be loaded is cached
// as nil and has none.
func (s *NodeShapes) Close() {
	for _, m := range s.modules {
		if m != nil {
			m.tree.Close()
		}
	}
}

// ExportMembers returns the members of the value file exports as name. ok is
// false when they cannot be known statically: a class, a function, or an
// object built from something that is not in the package source.
func (s *NodeShapes) ExportMembers(file, name string) (map[string]bool, bool) {
	mod := s.module(file)
	if mod == nil {
		return nil, false
	}
	value, vmod := s.exportValue(mod, name, 0)
	if value == nil {
		return nil, false
	}
	sh := s.valueShape(vmod, value, name, 0)
	if sh.open {
		return nil, false
	}
	return sh.keys, true
}

// ExportIsCallable reports whether file's export name is a class or function,
// the only exports a constructor api can name. known is false when the value
// is only decided at run time, such as a factory's result.
func (s *NodeShapes) ExportIsCallable(file, name string) (callable, known bool) {
	mod := s.module(file)
	if mod == nil {
		return false, false
	}
	value, vmod := s.exportValue(mod, name, 0)
	return s.callable(vmod, value, 0)
}

func (s *NodeShapes) callable(m *nodeShapeModule, n *sitter.Node, depth int) (callable, known bool) {
	n = nodeUnwrapValue(n)
	if n == nil || depth > nodeShapeDepth {
		return false, false
	}
	switch {
	case nodeIsFunction(n):
		return true, true
	case n.Type() == goNodeIdentifier:
		value, vm := s.binding(m, n, n.Content(m.src), depth)
		return s.callable(vm, value, depth+1)
	case n.Type() == nodeCallExpression:
		fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
		if fn != nil && args != nil && fn.Content(m.src) == nodeRequireFunction && args.NamedChildCount() == 1 {
			if target := s.relative(m, unquoteNodeString(args.NamedChild(0).Content(m.src))); target != nil {
				value, vm := s.exportValue(target, nodeDefaultExport, depth+1)
				return s.callable(vm, value, depth+1)
			}
		}
		return false, false // a factory may return a class
	case nodeIsLiteral(n):
		return false, true
	}
	return false, false
}

func nodeIsLiteral(n *sitter.Node) bool {
	switch n.Type() {
	case nodeStringNode, "number", "template_string", nodeLiteralTrue, nodeLiteralFalse, nodeLiteralNull, nodeObjectLiteral, "array", "regex":
		return true
	}
	return false
}

// valueShape is shapeOf, with a class or function read as its members.
func (s *NodeShapes) valueShape(m *nodeShapeModule, n *sitter.Node, name string, depth int) nodeShape {
	if n != nil && nodeIsFunction(n) {
		return s.functionShape(m, n, name)
	}
	sh := s.shapeOf(m, n, depth)
	// `var hotp = {}; hotp.gen = function..` builds the object after its literal.
	if n != nil && nodeUnwrapValue(n).Type() == nodeObjectLiteral && name != "" && !sh.open {
		m.walk(func(a *sitter.Node) {
			if a.Type() == nodeAssignmentExpression {
				s.addAssignedMember(m, a, name, &sh)
			}
		})
	}
	return sh
}

// functionShape is what a class or constructor function offers: its methods,
// fields and statics, and `Name.x` / `Name.prototype.x` assignments. Anything
// it inherits is not tracked, so a subclass is unknown.
func (s *NodeShapes) functionShape(m *nodeShapeModule, fn *sitter.Node, name string) nodeShape {
	if n := fn.ChildByFieldName(nodeFieldName); n != nil {
		name = n.Content(m.src)
	}
	sh := nodeClassBodyShape(m, fn)
	if sh.open || name == "" || name == nodeDefaultExport {
		return sh
	}
	m.walk(func(n *sitter.Node) {
		switch n.Type() {
		case nodeAssignmentExpression:
			s.addAssignedMember(m, n, name, &sh)
		case nodeCallExpression:
			if nodeInheritsFrom(m, n, name) {
				sh.open = true
			}
		}
	})
	return sh
}

// nodeClassBodyShape reads a class's methods and fields; a subclass is unknown.
func nodeClassBodyShape(m *nodeShapeModule, fn *sitter.Node) nodeShape {
	sh := nodeShape{keys: make(map[string]bool)}
	body := fn.ChildByFieldName("body")
	if body == nil || body.Type() != nodeClassBody {
		return sh
	}
	for i := 0; i < int(fn.NamedChildCount()); i++ {
		if fn.NamedChild(i).Type() == "class_heritage" {
			return open()
		}
	}
	for i := 0; i < int(body.NamedChildCount()); i++ {
		if key := nodeClassMemberName(m, body.NamedChild(i)); key != "" {
			sh.keys[key] = true
		}
	}
	return sh
}

func nodeClassMemberName(m *nodeShapeModule, member *sitter.Node) string {
	for _, field := range []string{nodeFieldName, "property"} {
		if key := member.ChildByFieldName(field); key != nil {
			return strings.TrimPrefix(key.Content(m.src), "#")
		}
	}
	return ""
}

// nodeInheritsFrom reports `inherits(name, Base)` and the like, which give
// name members this module does not list.
func nodeInheritsFrom(m *nodeShapeModule, call *sitter.Node, name string) bool {
	fn, args := call.ChildByFieldName("function"), call.ChildByFieldName("arguments")
	return fn != nil && args != nil && nodeInherits(fn.Content(m.src)) && args.NamedChildCount() > 0 &&
		strings.HasPrefix(args.NamedChild(0).Content(m.src), name)
}

func (s *NodeShapes) addAssignedMember(m *nodeShapeModule, n *sitter.Node, name string, sh *nodeShape) {
	left, right := n.ChildByFieldName("left"), n.ChildByFieldName("right")
	if left == nil || right == nil {
		return
	}
	target := left.Content(m.src)
	switch {
	case target == name+"."+nodePrototypeMember:
		sh.merge(s.shapeOf(m, right, 0))
	case strings.HasPrefix(target, name+"."+nodePrototypeMember+"."):
		sh.keys[strings.SplitN(strings.TrimPrefix(target, name+"."+nodePrototypeMember+"."), ".", 2)[0]] = true
	case strings.HasPrefix(target, name+"."):
		sh.keys[strings.SplitN(strings.TrimPrefix(target, name+"."), ".", 2)[0]] = true
	}
}

func nodeInherits(fn string) bool {
	return fn == "inherits" || strings.HasSuffix(fn, ".inherits") || fn == "Object.setPrototypeOf" || fn == "Object.assign"
}

func (s *NodeShapes) module(path string) *nodeShapeModule {
	if m, ok := s.modules[path]; ok {
		return m
	}
	s.modules[path] = nil
	if s.parser.parserForFile(path) == nil {
		return nil
	}
	src, err := readNodeSource(path)
	if err != nil {
		return nil
	}
	tree, err := s.parser.parseSource(path, src)
	if err != nil {
		return nil
	}
	m := &nodeShapeModule{path: path, src: src, tree: tree, root: tree.RootNode()}
	s.modules[path] = m
	return m
}

func (s *NodeShapes) relative(from *nodeShapeModule, spec string) *nodeShapeModule {
	if !strings.HasPrefix(spec, ".") {
		return nil // another package's values are not this package's API
	}
	base := filepath.Join(filepath.Dir(from.path), filepath.FromSlash(spec))
	candidates := []string{base}
	for _, ext := range []string{".js", ".ts", ".mjs", ".cjs"} {
		candidates = append(candidates, base+ext, filepath.Join(base, "index"+ext))
	}
	if strings.HasSuffix(base, ".js") {
		candidates = append(candidates, strings.TrimSuffix(base, ".js")+".ts")
	}
	for _, c := range candidates {
		if info, err := os.Stat(c); err == nil && !info.IsDir() {
			return s.module(c)
		}
	}
	return nil
}

func open() nodeShape { return nodeShape{open: true} }

func (sh *nodeShape) merge(o nodeShape) {
	if o.open {
		sh.open = true
		return
	}
	for k := range o.keys {
		sh.keys[k] = true
	}
}

func (s *NodeShapes) shapeOf(m *nodeShapeModule, n *sitter.Node, depth int) nodeShape {
	n = nodeUnwrapValue(n)
	if n == nil || depth > nodeShapeDepth {
		return open()
	}
	switch n.Type() {
	case nodeObjectLiteral:
		return s.objectShape(m, n, depth)
	case nodeCallExpression:
		return s.callShape(m, n, depth)
	case goNodeIdentifier:
		value, vm := s.binding(m, n, n.Content(m.src), depth)
		if value == nil {
			return open()
		}
		return s.valueShape(vm, value, n.Content(m.src), depth+1)
	}
	return open()
}

func (s *NodeShapes) objectShape(m *nodeShapeModule, obj *sitter.Node, depth int) nodeShape {
	sh := nodeShape{keys: make(map[string]bool)}
	for i := 0; i < int(obj.NamedChildCount()); i++ {
		member := obj.NamedChild(i)
		switch member.Type() {
		case nodeShorthandProperty:
			sh.keys[member.Content(m.src)] = true
		case nodePair, nodeMethodDefinition:
			field := nodeFieldKey
			if member.Type() == nodeMethodDefinition {
				field = nodeFieldName
			}
			key := member.ChildByFieldName(field)
			if key == nil || key.Type() == "computed_property_name" {
				return open()
			}
			sh.keys[unquoteNodeString(key.Content(m.src))] = true
		case nodeSpreadElement:
			if member.NamedChildCount() == 0 {
				return open()
			}
			sh.merge(s.shapeOf(m, member.NamedChild(0), depth+1))
		case goNodeComment:
		default:
			return open()
		}
		if sh.open {
			return sh
		}
	}
	return sh
}

func (s *NodeShapes) callShape(m *nodeShapeModule, call *sitter.Node, depth int) nodeShape {
	fn, args := call.ChildByFieldName("function"), call.ChildByFieldName("arguments")
	if fn == nil || args == nil {
		return open()
	}
	switch fn.Content(m.src) {
	case nodeObjectFreeze:
		if args.NamedChildCount() != 1 {
			return open()
		}
		return s.shapeOf(m, args.NamedChild(0), depth+1)
	case "Object.assign":
		sh := nodeShape{keys: make(map[string]bool)}
		for i := 0; i < int(args.NamedChildCount()); i++ {
			sh.merge(s.shapeOf(m, args.NamedChild(i), depth+1))
		}
		return sh
	case nodeRequireFunction:
		if args.NamedChildCount() == 1 && args.NamedChild(0).Type() == nodeStringNode {
			if target := s.relative(m, unquoteNodeString(args.NamedChild(0).Content(m.src))); target != nil {
				return s.moduleShape(target, depth+1)
			}
		}
		return open()
	}
	callee, cm := s.callee(m, fn, depth)
	if callee == nil {
		return open()
	}
	return s.returnShape(cm, callee, depth+1)
}

// callee resolves the function a call expression invokes.
func (s *NodeShapes) callee(m *nodeShapeModule, fn *sitter.Node, depth int) (*sitter.Node, *nodeShapeModule) {
	fn = nodeUnwrapValue(fn)
	if fn == nil {
		return nil, nil
	}
	switch fn.Type() {
	case goNodeIdentifier:
		value, vm := s.binding(m, fn, fn.Content(m.src), depth)
		if value != nil && nodeIsFunction(value) {
			return value, vm
		}
	case nodeArrowFunction, nodeFunctionExpression:
		return fn, m
	case nodeCallExpression: // require('./lib')(addon)
		inner := fn.ChildByFieldName("function")
		args := fn.ChildByFieldName("arguments")
		if inner != nil && args != nil && inner.Content(m.src) == nodeRequireFunction && args.NamedChildCount() == 1 {
			if target := s.relative(m, unquoteNodeString(args.NamedChild(0).Content(m.src))); target != nil {
				value, vm := s.exportValue(target, nodeDefaultExport, depth+1)
				if value != nil && nodeIsFunction(value) {
					return value, vm
				}
			}
		}
	}
	return nil, nil
}

// returnShape is the union of what a function returns; a function whose
// returns cannot all be read is unknown.
func (s *NodeShapes) returnShape(m *nodeShapeModule, fn *sitter.Node, depth int) nodeShape {
	body := fn.ChildByFieldName("body")
	if body == nil {
		return open()
	}
	if body.Type() != nodeStatementBlock {
		return s.shapeOf(m, body, depth)
	}
	sh := nodeShape{keys: make(map[string]bool)}
	found := false
	nodeWalkSkippingFunctions(body, func(n *sitter.Node) {
		if n.Type() != goNodeReturnStatement || sh.open {
			return
		}
		found = true
		if n.NamedChildCount() == 0 {
			return
		}
		sh.merge(s.shapeOf(m, n.NamedChild(0), depth))
	})
	if !found {
		return open()
	}
	return sh
}

// binding resolves a name visible at n: a declaration in an enclosing
// function, then the module's top level, then an import.
func (s *NodeShapes) binding(m *nodeShapeModule, at *sitter.Node, name string, depth int) (*sitter.Node, *nodeShapeModule) {
	for scope := at.Parent(); scope != nil; scope = scope.Parent() {
		if nodeIsFunction(scope) || scope.Type() == nodeMethodDefinition {
			if _, param := nodeScopeDeclaration(scope, name, m.src); param {
				return nil, nil // a parameter is only known at run time, and shadows outer names
			}
			continue
		}
		if scope.Type() != nodeStatementBlock && scope.Type() != nodeProgram {
			continue
		}
		if value := nodeShapeDeclaration(scope, name, m.src); value != nil {
			return value, m
		}
		if scope.Type() == nodeProgram {
			return s.importedBinding(m, scope, name, depth)
		}
	}
	return nil, nil
}

func (s *NodeShapes) importedBinding(m *nodeShapeModule, program *sitter.Node, name string, depth int) (*sitter.Node, *nodeShapeModule) {
	spec, imported := nodeImportOf(program, name, m.src)
	if spec == "" {
		return nil, nil
	}
	target := s.relative(m, spec)
	if target == nil {
		return nil, nil
	}
	return s.exportValue(target, imported, depth+1)
}

// exportValue returns the value a module exports as name ("default" for the
// module's own value), following re-exports.
func (s *NodeShapes) exportValue(m *nodeShapeModule, name string, depth int) (*sitter.Node, *nodeShapeModule) {
	s.exports.reached(depth)
	if m == nil || depth > nodeShapeDepth {
		return nil, nil
	}
	return s.exports.resolve(nodeExportRef{module: m, name: name}, depth, func() (*sitter.Node, *nodeShapeModule) {
		return s.exportValueUncached(m, name, depth)
	})
}

// exportValueUncached reads the module for exportValue, which remembers the
// answer.
func (s *NodeShapes) exportValueUncached(m *nodeShapeModule, name string, depth int) (*sitter.Node, *nodeShapeModule) {
	statements := m.topLevel()
	for _, stmt := range statements {
		switch stmt.Type() {
		case nodeExportKind:
			if value, vm := s.esExportValue(m, stmt, name, depth); value != nil {
				return value, vm
			}
		case nodeExpressionStatement:
			if value, vm := s.commonJSExportValue(m, stmt, name, depth); value != nil {
				return value, vm
			}
		}
	}
	if value := m.getters()[name]; value != nil {
		return s.getterValue(m, value, depth)
	}
	if target := s.directoryExport(m, name); target != nil {
		return s.exportValue(target, nodeDefaultExport, depth+1)
	}
	for _, stmt := range statements {
		if stmt.Type() != nodeExportKind || name == nodeDefaultExport {
			continue
		}
		if from := nodeStarExportSource(stmt, m.src); from != "" {
			if value, vm := s.exportValue(s.relative(m, from), name, depth+1); value != nil {
				return value, vm
			}
		}
	}
	return nil, nil
}

// getterValue is the value a property-defined export reads: the binding the
// getter names, followed as an exported shorthand is, or the expression.
func (s *NodeShapes) getterValue(m *nodeShapeModule, value *sitter.Node, depth int) (*sitter.Node, *nodeShapeModule) {
	if value.Type() == goNodeIdentifier {
		if bound, bm := s.binding(m, value, value.Content(m.src), depth); bound != nil {
			return bound, bm
		}
	}
	return value, m
}

func (s *NodeShapes) esExportValue(m *nodeShapeModule, stmt *sitter.Node, name string, depth int) (*sitter.Node, *nodeShapeModule) {
	if nodeIsDefaultExport(stmt) {
		if name != nodeDefaultExport {
			return nil, nil
		}
		if v := stmt.ChildByFieldName("value"); v != nil {
			return v, m
		}
		return stmt.ChildByFieldName("declaration"), m
	}
	if decl := stmt.ChildByFieldName("declaration"); decl != nil {
		return nodeDeclarationValue(decl, name, m.src), m
	}
	for j := 0; j < int(stmt.NamedChildCount()); j++ {
		clause := stmt.NamedChild(j)
		if clause.Type() != nodeExportClauseKind {
			continue
		}
		spec, local := nodeClauseSpecifier(clause, name, m.src)
		if spec == nil {
			continue
		}
		if source := stmt.ChildByFieldName("source"); source != nil {
			return s.exportValue(s.relative(m, unquoteNodeString(source.Content(m.src))), local, depth+1)
		}
		return s.binding(m, spec, local, depth)
	}
	return nil, nil
}

func nodeIsDefaultExport(stmt *sitter.Node) bool {
	for i := 0; i < int(stmt.ChildCount()); i++ {
		if stmt.Child(i).Type() == nodeDefaultExport {
			return true
		}
	}
	return false
}

// nodeDeclarationValue returns what `export function|class|const name` binds.
func nodeDeclarationValue(decl *sitter.Node, name string, src []byte) *sitter.Node {
	if n := decl.ChildByFieldName(nodeFieldName); n != nil && n.Content(src) == name {
		return decl
	}
	for j := 0; j < int(decl.NamedChildCount()); j++ {
		d := decl.NamedChild(j)
		if n := d.ChildByFieldName(nodeFieldName); d.Type() == nodeVariableDeclarator && n != nil && n.Content(src) == name {
			return d.ChildByFieldName("value")
		}
	}
	return nil
}

// nodeClauseSpecifier finds the `export { local as name }` specifier for name.
func nodeClauseSpecifier(clause *sitter.Node, name string, src []byte) (*sitter.Node, string) {
	for k := 0; k < int(clause.NamedChildCount()); k++ {
		spec := clause.NamedChild(k)
		local, exported := spec.ChildByFieldName(nodeFieldName), spec.ChildByFieldName("alias")
		if exported == nil {
			exported = local
		}
		if local != nil && unquoteNodeString(exported.Content(src)) == name {
			return spec, local.Content(src)
		}
	}
	return nil, ""
}

// moduleShape is the set of names a module exports, or the shape of what it
// assigns to module.exports.
func (s *NodeShapes) moduleShape(m *nodeShapeModule, depth int) nodeShape {
	if value, vm := s.exportValue(m, nodeDefaultExport, depth); value != nil {
		return s.shapeOf(vm, value, depth+1)
	}
	exports, err := NodeModuleExports(m.path)
	if err != nil || len(exports.StarFrom) > 0 {
		return open()
	}
	sh := nodeShape{keys: make(map[string]bool)}
	for k := range exports.Lines {
		sh.keys[k] = true
	}
	return sh
}

// nodeShapeCommonJSExport reads `exports.name = v`, `module.exports.name = v`,
// `module.exports = {name: v}` and, for "default", `module.exports = v`.
// commonJSExportValue returns the value stmt assigns to the CommonJS export
// name. `module.exports = { used }` exports the binding used, which is
// followed to its declaration.
func (s *NodeShapes) commonJSExportValue(m *nodeShapeModule, stmt *sitter.Node, name string, depth int) (*sitter.Node, *nodeShapeModule) {
	value := nodeShapeCommonJSExport(stmt, name, m.src)
	if value == nil {
		return nil, nil
	}
	if value.Type() == nodeShorthandProperty {
		return s.shorthandBinding(m, value, name, depth)
	}
	return value, m
}

// shorthandBinding follows the shorthand property `{ name }` to the binding
// it names. A name destructured from a value (`const { g } = make()`) is
// the property itself, which the value shapes follow into each value make
// returns; a single definition would keep only one.
func (s *NodeShapes) shorthandBinding(m *nodeShapeModule, at *sitter.Node, name string, depth int) (*sitter.Node, *nodeShapeModule) {
	if b, ok := m.nameBinding(at); ok && b.scope != nil && b.decl.member != "" {
		return at, m
	}
	return s.binding(m, at, name, depth)
}

func nodeShapeCommonJSExport(stmt *sitter.Node, name string, src []byte) *sitter.Node {
	if stmt.NamedChildCount() == 0 || stmt.NamedChild(0).Type() != nodeAssignmentExpression {
		return nil
	}
	expr := nodeExportsRebinding(stmt.NamedChild(0), src)
	left, right := expr.ChildByFieldName("left"), expr.ChildByFieldName("right")
	if left == nil || right == nil {
		return nil
	}
	if nodeForwardDeclaration(right, src) {
		return nil // tsc's `exports.a = exports.b = void 0`, assigned for real below
	}
	target := left.Content(src)
	switch {
	case target == nodeModuleExportsTarget && nodeToCommonJSObject(expr, src) != "":
		return nil // a bundle's export object: its getters name the exports
	case target == nodeModuleExportsTarget && name == nodeDefaultExport:
		return right
	case target == nodeModuleExportsTarget && right.Type() == nodeObjectLiteral:
		return nodeObjectLiteralEntry(right, name, src)
	case target == nodeCommonJSExportsObject+"."+name || target == nodeModuleExportsTarget+"."+name:
		return right
	}
	return nil
}

// nodeObjectLiteralEntry returns the value obj gives key name: a pair's value,
// or the shorthand property itself, which names a binding.
func nodeObjectLiteralEntry(obj *sitter.Node, name string, src []byte) *sitter.Node {
	for i := 0; i < int(obj.NamedChildCount()); i++ {
		switch p := obj.NamedChild(i); p.Type() {
		case nodePair:
			if key := p.ChildByFieldName("key"); key != nil && unquoteNodeString(key.Content(src)) == name {
				return p.ChildByFieldName("value")
			}
		case nodeShorthandProperty:
			if p.Content(src) == name {
				return p
			}
		}
	}
	return nil
}

// nodeShapeDeclaration finds `const|let|var name = v` or `function name` among
// the direct statements of a block or program.
func nodeShapeDeclaration(scope *sitter.Node, name string, src []byte) *sitter.Node {
	for i := 0; i < int(scope.NamedChildCount()); i++ {
		stmt := scope.NamedChild(i)
		if stmt.Type() == nodeExportKind {
			if decl := stmt.ChildByFieldName("declaration"); decl != nil {
				stmt = decl
			}
		}
		switch stmt.Type() {
		case nodeFunctionDeclaration, nodeClassDeclaration:
			if n := stmt.ChildByFieldName(nodeFieldName); n != nil && n.Content(src) == name {
				return stmt
			}
		case nodeLexicalDeclaration, nodeVariableDeclaration:
			for j := 0; j < int(stmt.NamedChildCount()); j++ {
				d := stmt.NamedChild(j)
				if n := d.ChildByFieldName(nodeFieldName); d.Type() == nodeVariableDeclarator && n != nil && n.Content(src) == name {
					return d.ChildByFieldName("value")
				}
			}
		}
	}
	return nil
}

// nodeImportOf returns the module and the imported name a top-level import
// binds to local ("default" for a default import, "" for a namespace).
func nodeImportOf(program *sitter.Node, local string, src []byte) (string, string) {
	for i := 0; i < int(program.NamedChildCount()); i++ {
		stmt := program.NamedChild(i)
		source := stmt.ChildByFieldName("source")
		if stmt.Type() != nodeImportStatement || source == nil {
			continue
		}
		imported := ""
		nodeWalk(stmt, func(n *sitter.Node) {
			if name := nodeImportedName(n, local, src); name != "" {
				imported = name
			}
		})
		if imported != "" {
			return unquoteNodeString(source.Content(src)), imported
		}
	}
	return "", ""
}

// nodeImportedName returns the imported name when n binds local.
func nodeImportedName(n *sitter.Node, local string, src []byte) string {
	switch n.Type() {
	case nodeImportSpecifier:
		name, alias := n.ChildByFieldName(nodeFieldName), n.ChildByFieldName("alias")
		if alias == nil {
			alias = name
		}
		if name != nil && alias.Content(src) == local {
			return unquoteNodeString(name.Content(src))
		}
	case goNodeIdentifier:
		if p := n.Parent(); p != nil && p.Type() == nodeImportClause && n.Content(src) == local {
			return nodeDefaultExport
		}
	}
	return ""
}

func nodeUnwrapValue(n *sitter.Node) *sitter.Node {
	for n != nil && (n.Type() == goNodeParenExpr || n.Type() == nodeAwaitExpression) && n.NamedChildCount() > 0 {
		n = n.NamedChild(int(n.NamedChildCount()) - 1)
	}
	return n
}

func nodeIsFunction(n *sitter.Node) bool {
	switch n.Type() {
	case nodeFunctionDeclaration, nodeFunctionExpression, nodeArrowFunction, nodeClassDeclaration, nodeClassExpression:
		return true
	}
	return false
}

// nodeWalkSkippingFunctions visits n's subtree without entering nested functions.
func nodeWalkSkippingFunctions(n *sitter.Node, visit func(*sitter.Node)) {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		c := n.NamedChild(i)
		if nodeIsFunction(c) || c.Type() == nodeMethodDefinition {
			continue
		}
		visit(c)
		nodeWalkSkippingFunctions(c, visit)
	}
}

// NodeCodeNames returns the identifiers a JavaScript or TypeScript file's code
// names, leaving out comments and strings.
func NodeCodeNames(path string) (map[string]bool, error) {
	parser := NewNodeParser()
	if parser.parserForFile(path) == nil {
		return nil, fmt.Errorf("callgraph: node names: unsupported source file %s", path)
	}
	src, err := readNodeSource(path)
	if err != nil {
		return nil, fmt.Errorf("callgraph: node names: read %s: %w", path, err)
	}
	tree, err := parser.parseSource(path, src)
	if err != nil {
		return nil, fmt.Errorf("callgraph: node names: parse %s: %w", path, err)
	}
	defer tree.Close()
	names := make(map[string]bool)
	nodeWalk(tree.RootNode(), func(n *sitter.Node) {
		switch n.Type() {
		case goNodeIdentifier, "property_identifier", nodeShorthandProperty, "private_property_identifier":
			names[strings.TrimPrefix(n.Content(src), "#")] = true
		}
	})
	return names, nil
}

// Definition returns where the value at name.members... of file's exports is
// defined: the function, method or class a consumer's call reaches. ok is
// false when the path cannot be followed statically.
func (s *NodeShapes) Definition(file, name string, members []string) (string, int, bool) {
	def, dm := s.definition(file, name, members)
	if def == nil {
		return "", 0, false
	}
	return dm.path, nodeLine(def), true
}

// definitionStart is Definition with the 1-based column the definition starts
// at, which tells a function apart from another value on its line.
func (s *NodeShapes) definitionStart(file, name string, members []string) (string, int, int, bool) {
	def, dm := s.definition(file, name, members)
	if def == nil {
		return "", 0, 0, false
	}
	return dm.path, nodeLine(def), int(def.StartPoint().Column) + 1, true
}

func (s *NodeShapes) definition(file, name string, members []string) (*sitter.Node, *nodeShapeModule) {
	mod := s.module(file)
	if mod == nil {
		return nil, nil
	}
	if value := assignedExportPath(mod, name, members); value != nil {
		if def, dm := s.definitionNode(mod, s.followExportAlias(mod, value, 0), 0); def != nil && !nodeIsUnresolvedValue(def, dm.src) {
			return def, dm
		}
	}
	value, vm := s.exportValue(mod, name, 0)
	for _, member := range members {
		if value == nil {
			break
		}
		value, vm = s.memberValue(vm, value, member, 0)
	}
	def, dm := s.definitionNode(vm, value, 0)
	if def != nil && !nodeIsUnresolvedValue(def, dm.src) {
		return def, dm
	}
	// The path ends in an expression the lookups above do not read: a
	// member of an instance (`exports.finalize = i.finalize`) or of another
	// module's export (`exports.verify = require('./vs').verify`). The
	// value shapes follow those to the function. A call stays the
	// definition of what it returns: `export const sha256 = wrap(..)` is
	// defined where it is written, not inside wrap.
	q := s.query()
	values := q.member(nodeShapeValue{m: mod, n: mod.root, module: true}, name, 0)
	for _, member := range members {
		var next []nodeShapeValue
		for _, v := range values {
			next = appendNodeValues(next, q.member(v, member, 0)...)
		}
		values = next
	}
	for _, v := range values {
		if v.callable() {
			return v.n, v.m
		}
	}
	return def, dm
}

// nodeIsUnresolvedValue reports an expression that names a value without
// being its definition: `f.bind(self)` among them, which is f.
func nodeIsUnresolvedValue(n *sitter.Node, src []byte) bool {
	switch n.Type() {
	case nodeMemberExpression, nodeSubscriptExpression, goNodeIdentifier, nodeThisNode, nodeShorthandProperty:
		return true
	case nodeCallExpression:
		callee := unwrapNodeCallee(n.ChildByFieldName("function"))
		if callee == nil || callee.Type() != nodeMemberExpression {
			return false
		}
		property := callee.ChildByFieldName("property")
		return property != nil && property.Content(src) == "bind"
	}
	return false
}

// definitionNode follows bindings and re-export requires to the node that
// defines a value.
func (s *NodeShapes) definitionNode(m *nodeShapeModule, n *sitter.Node, depth int) (*sitter.Node, *nodeShapeModule) {
	n = nodeUnwrapValue(n)
	if n == nil || depth > nodeShapeDepth {
		return nil, nil
	}
	switch n.Type() {
	case goNodeIdentifier:
		value, vm := s.binding(m, n, n.Content(m.src), depth)
		if value == nil {
			return nil, nil
		}
		return s.definitionNode(vm, value, depth+1)
	case nodeCallExpression:
		if target := s.requiredModule(m, n); target != nil {
			value, vm := s.exportValue(target, nodeDefaultExport, depth+1)
			return s.definitionNode(vm, value, depth+1)
		}
	}
	return n, m
}

func (s *NodeShapes) requiredModule(m *nodeShapeModule, call *sitter.Node) *nodeShapeModule {
	fn, args := call.ChildByFieldName("function"), call.ChildByFieldName("arguments")
	if fn == nil || args == nil || fn.Content(m.src) != nodeRequireFunction || args.NamedChildCount() != 1 ||
		args.NamedChild(0).Type() != nodeStringNode {
		return nil
	}
	return s.relative(m, unquoteNodeString(args.NamedChild(0).Content(m.src)))
}

// nodeDeclaratorName is the identifier a declarator binds value to (`hotp`
// in `var hotp = {}`), or "".
func nodeDeclaratorName(value *sitter.Node, src []byte) string {
	parent := value.Parent()
	if parent == nil || parent.Type() != nodeVariableDeclarator {
		return ""
	}
	name := parent.ChildByFieldName(nodeFieldName)
	if name == nil || name.Type() != goNodeIdentifier {
		return ""
	}
	return name.Content(src)
}

// memberValue returns the node that member of value is bound to.
func (s *NodeShapes) memberValue(m *nodeShapeModule, n *sitter.Node, member string, depth int) (*sitter.Node, *nodeShapeModule) {
	n = nodeUnwrapValue(n)
	if n == nil || depth > nodeShapeDepth {
		return nil, nil
	}
	switch {
	case n.Type() == goNodeIdentifier:
		value, vm := s.binding(m, n, n.Content(m.src), depth)
		if value != nil && nodeIsFunction(value) {
			return s.functionMember(vm, value, n.Content(m.src), member)
		}
		if found, fm := s.memberValue(vm, value, member, depth+1); found != nil {
			return found, fm
		}
		if value != nil && nodeUnwrapValue(value).Type() == nodeObjectLiteral {
			return nodeAssignedValue(vm, n.Content(m.src)+"."+member), vm
		}
		return nil, nil
	case n.Type() == nodeObjectLiteral:
		if found, fm := s.objectMember(m, n, member, depth); found != nil {
			return found, fm
		}
		// `var hotp = {}; hotp.gen = function..` adds the member after the
		// literal that `module.exports = { hotp }` reaches.
		if name := nodeDeclaratorName(n, m.src); name != "" {
			if found := nodeAssignedValue(m, name+"."+member); found != nil {
				return found, m
			}
		}
		return nil, nil
	case nodeIsFunction(n):
		return s.functionMember(m, n, "", member)
	case n.Type() == nodeCallExpression:
		return s.callMember(m, n, member, depth)
	}
	return nil, nil
}

func (s *NodeShapes) objectMember(m *nodeShapeModule, obj *sitter.Node, member string, depth int) (*sitter.Node, *nodeShapeModule) {
	for i := 0; i < int(obj.NamedChildCount()); i++ {
		if value, vm := s.objectEntryMember(m, obj.NamedChild(i), member, depth); value != nil {
			return value, vm
		}
	}
	return nil, nil
}

func (s *NodeShapes) objectEntryMember(m *nodeShapeModule, c *sitter.Node, member string, depth int) (*sitter.Node, *nodeShapeModule) {
	switch c.Type() {
	case nodeShorthandProperty:
		if c.Content(m.src) == member {
			return s.shorthandBinding(m, c, member, depth)
		}
	case nodePair:
		if key := c.ChildByFieldName(nodeFieldKey); key != nil && unquoteNodeString(key.Content(m.src)) == member {
			return c.ChildByFieldName("value"), m
		}
	case nodeMethodDefinition:
		if key := c.ChildByFieldName(nodeFieldName); key != nil && unquoteNodeString(key.Content(m.src)) == member {
			return c, m
		}
	case nodeSpreadElement:
		if c.NamedChildCount() > 0 {
			return s.memberValue(m, c.NamedChild(0), member, depth+1)
		}
	}
	return nil, nil
}

func (s *NodeShapes) callMember(m *nodeShapeModule, call *sitter.Node, member string, depth int) (*sitter.Node, *nodeShapeModule) {
	fn, args := call.ChildByFieldName("function"), call.ChildByFieldName("arguments")
	if fn == nil || args == nil {
		return nil, nil
	}
	switch fn.Content(m.src) {
	case nodeObjectFreeze:
		if args.NamedChildCount() == 1 {
			return s.memberValue(m, args.NamedChild(0), member, depth+1)
		}
		return nil, nil
	case nodeRequireFunction:
		if target := s.requiredModule(m, call); target != nil {
			if value, vm := s.exportValue(target, member, depth+1); value != nil {
				return value, vm
			}
			value, vm := s.exportValue(target, nodeDefaultExport, depth+1)
			return s.memberValue(vm, value, member, depth+1)
		}
		return nil, nil
	}
	callee, cm := s.callee(m, fn, depth)
	if callee == nil {
		return nil, nil
	}
	body := callee.ChildByFieldName("body")
	if body == nil {
		return nil, nil
	}
	if body.Type() != nodeStatementBlock {
		return s.memberValue(cm, body, member, depth+1)
	}
	var value *sitter.Node
	var vm *nodeShapeModule
	nodeWalkSkippingFunctions(body, func(n *sitter.Node) {
		if value == nil && n.Type() == goNodeReturnStatement && n.NamedChildCount() > 0 {
			value, vm = s.memberValue(cm, n.NamedChild(0), member, depth+1)
		}
	})
	return value, vm
}

// functionMember finds a class method or a `Name.member` / `Name.prototype.member`
// assignment.
func (s *NodeShapes) functionMember(m *nodeShapeModule, fn *sitter.Node, name, member string) (*sitter.Node, *nodeShapeModule) {
	if n := fn.ChildByFieldName(nodeFieldName); n != nil {
		name = n.Content(m.src)
	}
	if body := fn.ChildByFieldName("body"); body != nil && body.Type() == nodeClassBody {
		for i := 0; i < int(body.NamedChildCount()); i++ {
			if nodeClassMemberName(m, body.NamedChild(i)) == member {
				return body.NamedChild(i), m
			}
		}
	}
	if name == "" {
		return nil, nil
	}
	return nodeAssignedValue(m, name+"."+member, name+"."+nodePrototypeMember+"."+member), m
}

// nodeAssignedValue returns the right side of the first assignment to one of
// targets, each of the form `base.member`.
func nodeAssignedValue(m *nodeShapeModule, targets ...string) *sitter.Node {
	var found *sitter.Node
	first := 0
	for _, target := range targets {
		if t := m.assignments().byTarget[target]; t != nil && (found == nil || t.firstOrder < first) {
			found, first = t.first, t.firstOrder
		}
	}
	return found
}

// assignedExportPath finds `exports.name.m1 = v`, or the same through an alias
// of the exports object (`var nacl = exports; nacl.box.before = v`).
func assignedExportPath(m *nodeShapeModule, name string, members []string) *sitter.Node {
	suffix := "." + strings.Join(append([]string{name}, members...), ".")
	assigned := m.assignments()
	var found *sitter.Node
	first := 0
	try := func(base string) {
		target := base + suffix
		if strings.Index(target, suffix) != len(base) {
			return // the path starts inside base: `a.x.a.x` is not alias a's path x.a.x
		}
		if t := assigned.byTarget[target]; t != nil && t.defined != nil && (found == nil || t.definedOrder < first) {
			found, first = t.defined, t.definedOrder
		}
	}
	for alias := range assigned.aliases {
		try(alias)
	}
	try(nodeCommonJSExportsObject)
	try(nodeModuleExportsTarget)
	return found
}

// Constructor returns the line of the `constructor` of the class defined at
// file:line, the function `new` runs.
func (s *NodeShapes) Constructor(file string, line int) (int, bool) {
	mod := s.module(file)
	if mod == nil {
		return 0, false
	}
	found := 0
	mod.walk(func(n *sitter.Node) {
		if found != 0 || nodeLine(n) != line || (n.Type() != nodeClassDeclaration && n.Type() != nodeClassExpression) {
			return
		}
		if body := n.ChildByFieldName("body"); body != nil {
			for i := 0; i < int(body.NamedChildCount()); i++ {
				if c := body.NamedChild(i); c.Type() == nodeMethodDefinition && nodeClassMemberName(mod, c) == "constructor" {
					found = nodeLine(c)
				}
			}
		}
	})
	return found, found != 0
}

// followExportAlias follows `nacl.box.after = nacl.secretbox` to the value
// assigned to nacl.secretbox when nacl is the exports object.
func (s *NodeShapes) followExportAlias(m *nodeShapeModule, value *sitter.Node, depth int) *sitter.Node {
	if value == nil || value.Type() != nodeMemberExpression || depth > nodeShapeDepth {
		return value
	}
	base, path, ok := strings.Cut(value.Content(m.src), ".")
	if !ok {
		return value
	}
	if !m.assignments().aliases[base] && base != nodeCommonJSExportsObject {
		return value
	}
	parts := strings.Split(path, ".")
	if next := assignedExportPath(m, parts[0], parts[1:]); next != nil {
		return s.followExportAlias(m, next, depth+1)
	}
	return value
}

// nodeExportsRebinding is the `module.exports = value` assignment inside
// `exports = module.exports = value`, which only keeps the `exports` alias
// pointing at the new exports object; any other expression is itself.
func nodeExportsRebinding(expr *sitter.Node, src []byte) *sitter.Node {
	if expr.Type() != nodeAssignmentExpression {
		return expr
	}
	left, right := expr.ChildByFieldName("left"), expr.ChildByFieldName("right")
	if left == nil || right == nil || left.Content(src) != nodeCommonJSExportsObject || right.Type() != nodeAssignmentExpression {
		return expr
	}
	if inner := right.ChildByFieldName("left"); inner != nil && inner.Content(src) == nodeModuleExportsTarget {
		return right
	}
	return expr
}
