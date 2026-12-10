// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// c_address_taken.go gives a C or C++ function whose address is taken an
// edge even when the graph does not declare it (graph-algo-c-5,
// graph-algo-cpp-6). `static decoder_fn table[] = { LZ4_decompress_safe };`
// names a function of another directory or another component: the builder
// used to drop the reference, because a reference was kept only to a declared
// function, so a library function an application reaches only through a
// table, a callback registration or a stored pointer read unreachable.
//
// A reference to a function the graph does not declare is now an external
// call, keyed as a call of the same name in the same place would be, so a
// stitch links it as it links that call; the fragment marks it
// address_taken. A name the file itself declares as something other than a
// function (a macro, an enumerator, a variable at file or namespace scope),
// a data member, and the standard library's objects are no function, and stay
// out.

// AddressTakenKind is the kind of a fragment's external call that is a
// reference to a function, not a call of it (graph-fragment-1.42).
const AddressTakenKind = "address_taken"

// cBuiltinObjectNames are the C library's objects and constants, and the
// compiler's names, a value position names most often; none is a function.
var cBuiltinObjectNames = map[string]bool{
	"NULL": true, "EOF": true, "errno": true, "stdin": true, "stdout": true, "stderr": true,
	"true": true, "false": true, "this": true, "nullptr": true,
	"__LINE__": true, "__FILE__": true, "__func__": true, "__FUNCTION__": true,
	// Type names a macro's argument holds (`va_arg(ap, char *)`).
	"char": true, "short": true, "int": true, "long": true, "unsigned": true, "signed": true,
	"float": true, "double": true, "void": true,
}

// cNonFunctionNames returns the names a file declares as something other
// than a function: every macro it defines, every enumerator, and every
// variable declared outside a function body (at file scope, in a namespace,
// in an extern "C" block). A name the file defines a function of is never
// one of them.
func cNonFunctionNames(root *sitter.Node, src []byte) map[string]bool {
	names := map[string]bool{}
	functions := map[string]bool{}
	var visit func(n *sitter.Node)
	visit = func(n *sitter.Node) {
		switch n.Type() {
		case cNodeFunctionDefinition:
			if name := cDeclaratorName(n.ChildByFieldName("declarator"), src); name != "" {
				functions[name] = true
			}
			return
		case cNodePreprocDef, cNodePreprocFunctionDef:
			if name := n.ChildByFieldName("name"); name != nil {
				names[name.Content(src)] = true
			}
		case "enumerator":
			if name := n.ChildByFieldName("name"); name != nil {
				names[name.Content(src)] = true
			}
			return
		case "declaration":
			for i := 0; i < int(n.ChildCount()); i++ {
				if n.FieldNameForChild(i) != "declarator" {
					continue
				}
				child := n.Child(i)
				if child.Type() == "init_declarator" {
					child = child.ChildByFieldName("declarator")
				}
				if name, _ := cDeclaredName(child, src); name != "" {
					names[name] = true
				}
			}
		}
		for i := 0; i < int(n.ChildCount()); i++ {
			visit(n.Child(i))
		}
	}
	visit(root)
	for name := range functions {
		delete(names, name)
	}
	return names
}

// dropNonFunctionReferences removes from each function's references those
// that name one of names or a builtin object: they read a value, not a
// function.
func dropNonFunctionReferences(fns []FunctionDecl, names map[string]bool) {
	for i := range fns {
		calls := fns[i].ImplicitCalls
		kept := calls[:0]
		for j := range calls {
			if ref := &calls[j]; ref.Reference && (names[ref.Callee.Name] || ref.Callee.Type == "" && cBuiltinObjectNames[ref.Callee.Name]) {
				continue
			}
			kept = append(kept, calls[j])
		}
		fns[i].ImplicitCalls = kept
	}
}

// cppValueReferences lists the reference calls a C++ function body (and its
// member initializer list, inits) makes: every free or qualified function
// name it reads as a value, in the positions C's are read in, a
// constructor's argument list included. Locals are the names the function
// binds; a name of the std namespace is never one of the project's or a
// component's.
func cppValueReferences(body, inits *sitter.Node, src []byte, filePath, packagePath string, staticFunctions, localTypes, locals map[string]bool) []FunctionCall {
	scoped := cppScopedNames(body, src)
	var out []FunctionCall
	add := func(ident *sitter.Node) {
		if ref := cppReference(ident, src, filePath, packagePath, staticFunctions, localTypes); ref != nil && !locals[ref.Callee.Name] && !scoped[ref.Callee.Name] {
			out = appendCallbackReference(out, ref)
		}
	}
	read := func(n *sitter.Node) {
		for _, value := range cppValueOperands(n) {
			for _, ident := range cppValueIdentifiers(value) {
				add(ident)
			}
		}
		// A function body never declares a function: `Task t(read_func,
		// d)` constructs t.
		for _, ident := range cppConstructorArgumentNames(n, src, localTypes) {
			add(ident)
		}
	}
	for _, root := range []*sitter.Node{inits, body} {
		if root != nil {
			walkCNodes(root, read)
		}
	}
	return out
}

// cppConstructorArgumentNames returns the arguments of a declaration
// tree-sitter read as a function's but that constructs an object, `Task
// t(read_func, d)` (every argument a bare name, see
// cppParametersReadAsArguments): each a name a value can be, less the
// class types the file declares. Nil for any other node.
func cppConstructorArgumentNames(n *sitter.Node, src []byte, localTypes map[string]bool) []*sitter.Node {
	if n.Type() != cppNodeDeclaration || cppConstructedName(n.ChildByFieldName("type"), src) == "" || cppExternDeclaration(n, src) {
		return nil
	}
	var out []*sitter.Node
	for i := 0; i < int(n.ChildCount()); i++ {
		declarator := n.Child(i)
		if n.FieldNameForChild(i) != "declarator" || declarator.Type() != cppNodeFunctionDeclarator {
			continue
		}
		parameters := declarator.ChildByFieldName("parameters")
		if !cppParametersReadAsArguments(declarator, parameters) {
			continue
		}
		for j := 0; j < int(parameters.NamedChildCount()); j++ {
			name := parameters.NamedChild(j).ChildByFieldName("type")
			if !localTypes[cppCanonicalType(name.Content(src))] {
				out = append(out, name)
			}
		}
	}
	return out
}

// cppValueOperands is cValueOperands with the arguments of every
// construction: a member initializer's (`m_cb(&handler)`), a direct
// initialization's (`T v(f)`, `T v{f}`), a new expression's (`new T(f)`,
// `new T{f}`) and a compound literal's (`T{f}`).
func cppValueOperands(n *sitter.Node) []*sitter.Node {
	switch n.Type() {
	case cppNodeNewExpression:
		if args := n.ChildByFieldName("arguments"); args != nil {
			return cppListElements(args)
		}
		return nil
	case cppNodeCompoundLiteral:
		if value := n.ChildByFieldName("value"); value != nil {
			return cppListElements(value)
		}
		return nil
	case "field_initializer":
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if args := n.NamedChild(i); args.Type() == "argument_list" || args.Type() == "initializer_list" {
				return cppListElements(args)
			}
		}
		return nil
	case "init_declarator":
		if value := n.ChildByFieldName("value"); value != nil && value.Type() == "argument_list" {
			return cppListElements(value)
		}
	}
	return cValueOperands(n)
}

func cppListElements(list *sitter.Node) []*sitter.Node {
	out := make([]*sitter.Node, 0, list.NamedChildCount())
	for i := 0; i < int(list.NamedChildCount()); i++ {
		out = append(out, list.NamedChild(i))
	}
	return out
}

// cppValueIdentifiers is cValueIdentifiers with qualified names (`ns::f`,
// `&Class::method`).
func cppValueIdentifiers(n *sitter.Node) []*sitter.Node {
	if n == nil {
		return nil
	}
	switch n.Type() {
	case cppNodeQualifiedIdentifier:
		return []*sitter.Node{n}
	case "parenthesized_expression":
		if n.NamedChildCount() == 1 {
			return cppValueIdentifiers(n.NamedChild(0))
		}
	case "cast_expression":
		return cppValueIdentifiers(n.ChildByFieldName("value"))
	case "pointer_expression":
		if op := n.ChildByFieldName("operator"); op != nil && op.Type() == "&" {
			return cppValueIdentifiers(n.ChildByFieldName("argument"))
		}
	case "conditional_expression":
		return append(cppValueIdentifiers(n.ChildByFieldName("consequence")), cppValueIdentifiers(n.ChildByFieldName("alternative"))...)
	case "initializer_list":
		var out []*sitter.Node
		for i := 0; i < int(n.NamedChildCount()); i++ {
			out = append(out, cppValueIdentifiers(n.NamedChild(i))...)
		}
		return out
	case "initializer_pair":
		return cppValueIdentifiers(n.ChildByFieldName("value"))
	}
	return cValueIdentifiers(n)
}

// cppReference is the reference call ident stands for, keyed as a call of the
// name in the same place, or nil for a name of std or no plain name.
func cppReference(ident *sitter.Node, src []byte, filePath, packagePath string, staticFunctions, localTypes map[string]bool) *FunctionCall {
	call := &FunctionCall{
		Callee:    FunctionID{Package: packagePath},
		Raw:       ident.Content(src),
		FilePath:  filePath,
		Line:      int(ident.StartPoint().Row) + 1,
		StartCol:  int(ident.StartPoint().Column) + 1,
		EndCol:    int(ident.EndPoint().Column) + 1,
		EndLine:   int(ident.EndPoint().Row) + 1,
		Reference: true,
	}
	switch ident.Type() {
	case cNodeIdentifier, cppNodeTypeIdentifier:
		call.Callee.Name = call.Raw
		call.Callee.Package = cFunctionPackage(packagePath, filePath, call.Callee.Name, staticFunctions)
		call.cpp = &cppCallFacts{shape: cppCallFree}
	case cppNodeQualifiedIdentifier:
		scope, name := cppQualifiedCallee(ident, src)
		scope = strings.TrimPrefix(scope, "::")
		if scope == "" || name == "" || scope == "std" || strings.HasPrefix(scope, "std::") {
			return nil
		}
		call.Callee.Name, call.Callee.Type = name, scope
		call.cpp = &cppCallFacts{shape: cppCallQualified, scope: scope}
		if localTypes[scope+"::"+name] {
			call.Callee.Linkage = LinkageInternal
		}
	default:
		return nil
	}
	return call
}

// cppScopedNames returns the names a C++ body binds that are not local
// declarations: a lambda's and a catch clause's parameters, a range for's
// variable and a structured binding's names.
func cppScopedNames(body *sitter.Node, src []byte) map[string]bool {
	names := map[string]bool{}
	if body == nil {
		return names
	}
	walkCNodes(body, func(n *sitter.Node) {
		switch n.Type() {
		case "parameter_declaration", "optional_parameter_declaration":
			if name := cppVariableDeclaratorName(n.ChildByFieldName("declarator"), src); name != "" {
				names[name] = true
			}
		case "for_range_loop":
			if name := cppVariableDeclaratorName(n.ChildByFieldName("declarator"), src); name != "" {
				names[name] = true
			}
		case "structured_binding_declarator":
			for i := 0; i < int(n.NamedChildCount()); i++ {
				if child := n.NamedChild(i); child.Type() == cNodeIdentifier {
					names[child.Content(src)] = true
				}
			}
		}
	})
	return names
}

// cppFileVarinit is C's <varinit:file> for a C++ file: the references of
// its initializers at file and namespace scope, in every value position of
// the initializer (`static auto t = std::make_unique<Task>(f)`). A
// declaration tree-sitter reads as a function's (`static Task t(f, g);`)
// stays a prototype at file scope, where it usually is one, unless an
// argument names a function the file defines.
func cppFileVarinit(root *sitter.Node, src []byte, filePath, packagePath string, staticFunctions, localTypes map[string]bool) *FunctionDecl {
	var refs []FunctionCall
	defined := cppDefinedFunctionNames(root, src)
	add := func(ident *sitter.Node, scope string) {
		if ref := cppReference(ident, src, filePath, packagePath, staticFunctions, localTypes); ref != nil {
			if ref.cpp.shape == cppCallFree {
				// Looked up from the namespace it is written in.
				ref.cpp.scope = scope
			}
			refs = appendCallbackReference(refs, ref)
		}
	}
	var visit func(n *sitter.Node, scope string)
	visit = func(n *sitter.Node, scope string) {
		switch n.Type() {
		case cNodeFunctionDefinition, "class_specifier", "struct_specifier", "union_specifier", "lambda_expression":
			return
		case cppNodeDeclaration:
			for _, ident := range cppConstructorArgumentNames(n, src, localTypes) {
				if _, name := cppQualifiedCallee(ident, src); defined[name] {
					add(ident, scope)
				}
			}
		case "init_declarator":
			walkCValues(n, func(m *sitter.Node) {
				for _, value := range cppValueOperands(m) {
					for _, ident := range cppValueIdentifiers(value) {
						add(ident, scope)
					}
				}
			})
			return
		}
		scope = cppNestedScope(n, src, scope)
		for i := 0; i < int(n.ChildCount()); i++ {
			visit(n.Child(i), scope)
		}
	}
	visit(root, "")
	decl := cVarinitDecl(root, filePath, packagePath, refs)
	if decl != nil {
		decl.cpp = &cppFunctionFacts{}
	}
	return decl
}

// walkCValues walks n as walkCNodes does, but not into a lambda's body,
// which is a function of its own.
func walkCValues(n *sitter.Node, visit func(*sitter.Node)) {
	if n.Type() == lambdaExpressionNode {
		return
	}
	visit(n)
	for i := 0; i < int(n.ChildCount()); i++ {
		walkCValues(n.Child(i), visit)
	}
}

// cppDefinedFunctionNames returns the names of the free functions a file
// defines.
func cppDefinedFunctionNames(root *sitter.Node, src []byte) map[string]bool {
	names := map[string]bool{}
	walkCNodes(root, func(n *sitter.Node) {
		if n.Type() != cNodeFunctionDefinition {
			return
		}
		if name := cDeclaratorName(n.ChildByFieldName("declarator"), src); name != "" {
			names[name] = true
		}
	})
	return names
}
