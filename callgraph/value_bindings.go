// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	sitter "github.com/smacker/go-tree-sitter"
)

// ValueBinding is one write of a plain name that the file also assigns a
// string, list or map literal somewhere: an assignment or declaration of the
// name (Text holds the value when it is such a literal, and is empty for any
// other value, a parameter, a loop target, an import...), or a write that is
// no assignment of it (Kind). A list or map literal written as a call's
// argument is recorded too, with no name: it places the literal's entries in
// the file.
type ValueBinding struct {
	Name string
	// Line and Col are where the value starts, or the write.
	Line, Col int
	CallerKey string
	Text      string
	// Kind is "" for an assignment or declaration, ValueMutated for a write
	// into the value or a reassignment that declares nothing (`x[k] = v`,
	// `x.append(v)`, `x += v`, JavaScript `x = v` of an outer variable), and
	// ValueOuter for a Python global or nonlocal declaration.
	Kind string
	// FuncStart and FuncEnd are the lines of the innermost function or
	// class body the write is in; 0 at module level.
	FuncStart, FuncEnd int
	// BlockEnd is the last line of the innermost branch, loop or try block
	// the write is in, within its function; 0 when it is in none.
	BlockEnd int
	// LoopStart and LoopEnd are the lines of the outermost loop the write is
	// in, within its function; 0 when it is in none.
	LoopStart, LoopEnd int
}

// Kinds of a ValueBinding that is no assignment.
const (
	ValueMutated = "mutated"
	ValueOuter   = "outer"
	// ValueScope is a function or class body of a file with value bindings,
	// with no name: FuncStart and FuncEnd are its lines.
	ValueScope = "scope"
	// ValueDiscarded is a call at Line and Col whose result is assigned to
	// Name and never used: see discardedResults.
	ValueDiscarded = "discarded"
)

// maxValueBindingText bounds a recorded value: a larger one is data, not configuration.
const maxValueBindingText = 16 << 10

// WithValueBindings makes the Python and Node parsers record each file's
// value bindings (ValueBinding), for a reader that resolves a name passed to
// a call to the literal it holds. Off by default.
func WithValueBindings(on bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.valueBindings = on
	}
}

var (
	pythonContainerKinds = map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true}
	nodeContainerKinds   = map[string]bool{"array": true, "object": true}
	pythonValueKinds     = map[string]bool{"list": true, "tuple": true, "set": true, "dictionary": true, "string": true, "concatenated_string": true}
	nodeValueKinds       = map[string]bool{"array": true, "object": true, "string": true, "template_string": true}
	argumentListKinds    = map[string]bool{"argument_list": true, "arguments": true}
	// valueScopeKinds open a scope of names: a function or a class body.
	valueScopeKinds = map[string]bool{
		"function_definition": true, "lambda": true, "class_definition": true,
		"function_declaration": true, "function_expression": true, "function": true, "arrow_function": true,
		"method_definition": true, "generator_function": true, "generator_function_declaration": true, "class_declaration": true, "class": true,
	}
	valueLoopKinds = map[string]bool{"for_statement": true, "while_statement": true, "for_in_statement": true, "do_statement": true}
	// valueBranchKinds may not run, or run more than once.
	valueBranchKinds = map[string]bool{
		"if_statement": true, "elif_clause": true, "else_clause": true, "try_statement": true, "except_clause": true, "finally_clause": true,
		"match_statement": true, "case_clause": true, "catch_clause": true, "switch_statement": true, "switch_case": true, "switch_default": true,
		"conditional_expression": true, "ternary_expression": true,
		"for_statement": true, "while_statement": true, "for_in_statement": true, "do_statement": true,
	}
	// valueMutators are the methods that change the list or map they are called on.
	valueMutators = map[string]bool{
		"append": true, "extend": true, "insert": true, "update": true, "setdefault": true, "pop": true, "popitem": true, "remove": true,
		"clear": true, "add": true, "discard": true, "sort": true, "reverse": true,
		"push": true, "unshift": true, "shift": true, "splice": true, "fill": true, "copyWithin": true, "set": true, "delete": true,
	}
)

// valueScope is where a write is: its function and the blocks around it.
type valueScope struct {
	funcStart, funcEnd, blockEnd, loopStart, loopEnd int
}

// collectValueBindings lists, in source order, the writes of the names the
// file assigns a value literal (Python `X = [...]`, `X: T = {...}`; Node
// `const X = {...}`, `X = "..."`), and the list and map literals written as
// call arguments.
func collectValueBindings(root *sitter.Node, src []byte, functions []FunctionDecl, modulePath string, python bool) []ValueBinding {
	moduleKey := FunctionID{Package: modulePath, Name: moduleInitMethodName}.String()
	var out []ValueBinding
	kinds, containers := nodeValueKinds, nodeContainerKinds
	if python {
		kinds, containers = pythonValueKinds, pythonContainerKinds
	}
	record := func(name, kind string, at, value *sitter.Node, sc valueScope) {
		b := ValueBinding{
			Name: name, Kind: kind, Line: int(at.StartPoint().Row) + 1, Col: int(at.StartPoint().Column) + 1,
			FuncStart: sc.funcStart, FuncEnd: sc.funcEnd, BlockEnd: sc.blockEnd, LoopStart: sc.loopStart, LoopEnd: sc.loopEnd,
		}
		if value != nil {
			if v := unwrapValueCast(value); (kind == "" || kind == valueAssigned) && kinds[v.Type()] && v.EndByte()-v.StartByte() <= maxValueBindingText {
				b.Text, b.Line, b.Col = v.Content(src), int(v.StartPoint().Row)+1, int(v.StartPoint().Column)+1
			}
		}
		b.CallerKey = enclosingFunctionKeyAt(functions, b.Line, b.Col, moduleKey)
		out = append(out, b)
	}
	// bind records an assignment or declaration of every name in target.
	bind := func(target, value *sitter.Node, sc valueScope) {
		if target == nil {
			return
		}
		if target.Type() == goNodeIdentifier {
			record(target.Content(src), "", target, value, sc)
			return
		}
		if id := valueRoot(target); id != nil { // x[k] = v, x.k = v
			record(id.Content(src), ValueMutated, target, nil, sc)
			return
		}
		for _, id := range patternIdentifiers(target) {
			record(id.Content(src), "", id, nil, sc)
		}
	}
	mutate := func(target *sitter.Node, sc valueScope) {
		if target == nil {
			return
		}
		if id := valueRoot(target); id != nil {
			record(id.Content(src), ValueMutated, target, nil, sc)
		} else if target.Type() == goNodeIdentifier {
			record(target.Content(src), ValueMutated, target, nil, sc)
		}
	}
	var walk func(n *sitter.Node, sc valueScope)
	walk = func(n *sitter.Node, sc valueScope) { //nolint:gocyclo // one case per kind of write
		if n == nil {
			return
		}
		line, end := int(n.StartPoint().Row)+1, int(n.EndPoint().Row)+1
		kind := n.Type()
		inner := sc
		switch {
		case valueScopeKinds[kind]:
			// The name of a function or class is a name of the scope around it.
			if name := n.ChildByFieldName("name"); name != nil && name.Type() == goNodeIdentifier {
				record(name.Content(src), "", name, nil, sc)
			}
			inner = valueScope{funcStart: line, funcEnd: end}
			out = append(out, ValueBinding{Kind: ValueScope, Line: line, FuncStart: line, FuncEnd: end})
			for _, field := range []string{"parameters", "parameter"} {
				if params := n.ChildByFieldName(field); params != nil {
					for _, id := range patternIdentifiers(params) {
						record(id.Content(src), "", id, nil, inner)
					}
				}
			}
		case valueBranchKinds[kind]:
			inner.blockEnd = end
			if valueLoopKinds[kind] && inner.loopStart == 0 {
				inner.loopStart, inner.loopEnd = line, end
			}
		}
		switch kind {
		case "assignment":
			if python {
				bind(n.ChildByFieldName("left"), n.ChildByFieldName("right"), sc)
			}
		case nodeVariableDeclarator:
			bind(n.ChildByFieldName("name"), n.ChildByFieldName("value"), sc)
		case nodeAssignmentExpression:
			// Without a declaration in the same function it writes an outer variable (linkNodeAssignments).
			if left := n.ChildByFieldName("left"); left != nil && left.Type() == goNodeIdentifier {
				record(left.Content(src), valueAssigned, left, n.ChildByFieldName("right"), sc)
			} else {
				bind(left, nil, sc)
			}
		case "augmented_assignment", "augmented_assignment_expression":
			mutate(n.ChildByFieldName("left"), sc)
		case "update_expression":
			mutate(n.ChildByFieldName("argument"), sc)
		case "delete_statement":
			for i := 0; i < int(n.NamedChildCount()); i++ {
				mutate(n.NamedChild(i), sc)
			}
		case "unary_expression":
			if op := n.ChildByFieldName("operator"); op != nil && op.Content(src) == "delete" {
				mutate(n.ChildByFieldName("argument"), sc)
			}
		case "for_statement", "for_in_statement", "for_in_clause":
			if left := n.ChildByFieldName("left"); left != nil {
				for _, id := range patternIdentifiers(left) {
					record(id.Content(src), "", id, nil, inner)
				}
			}
		case "as_pattern":
			if alias := n.ChildByFieldName("alias"); alias != nil {
				for _, id := range patternIdentifiers(alias) {
					record(id.Content(src), "", id, nil, sc)
				}
			}
		case "named_expression":
			bind(n.ChildByFieldName("name"), nil, sc)
		case "catch_clause":
			if p := n.ChildByFieldName("parameter"); p != nil {
				for _, id := range patternIdentifiers(p) {
					record(id.Content(src), "", id, nil, inner)
				}
			}
		case "global_statement", "nonlocal_statement":
			for i := 0; i < int(n.NamedChildCount()); i++ {
				if id := n.NamedChild(i); id.Type() == goNodeIdentifier {
					record(id.Content(src), ValueOuter, id, nil, sc)
				}
			}
		case "aliased_import", "import_specifier", "namespace_import", "import_clause":
			// The name the import binds is the last identifier it writes.
			var last *sitter.Node
			for i := 0; i < int(n.NamedChildCount()); i++ {
				if c := n.NamedChild(i); c.Type() == goNodeIdentifier {
					last = c
				}
			}
			if last != nil {
				record(last.Content(src), "", last, nil, sc)
			}
		case "import_from_statement", "import_statement":
			for j := 0; j < int(n.ChildCount()); j++ {
				if c := n.Child(j); c.Type() == "dotted_name" && c.NamedChildCount() > 0 && n.FieldNameForChild(j) == "name" {
					record(c.NamedChild(0).Content(src), "", c, nil, sc)
				}
			}
		case "call", "call_expression":
			fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
			if fn == nil {
				break
			}
			obj, prop := fn.ChildByFieldName("object"), fn.ChildByFieldName("attribute")
			if prop == nil {
				prop = fn.ChildByFieldName("property")
			}
			switch {
			case obj == nil || prop == nil:
			case obj.Type() == goNodeIdentifier && valueMutators[prop.Content(src)]:
				record(obj.Content(src), ValueMutated, n, nil, sc)
			case obj.Content(src) == "Object" && prop.Content(src) == "assign" && args != nil && args.NamedChildCount() > 0:
				mutate(args.NamedChild(0), sc)
			}
		}
		if argumentListKinds[kind] {
			for i := 0; i < int(n.NamedChildCount()); i++ {
				arg := n.NamedChild(i)
				if arg.Type() == "keyword_argument" {
					arg = arg.ChildByFieldName("value")
				}
				if arg != nil && containers[unwrapValueCast(arg).Type()] {
					record("", "", arg, arg, sc)
				}
			}
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i), inner)
		}
	}
	walk(root, valueScope{})
	return append(linkNodeAssignments(literalNames(out)), discardedResults(root, src)...)
}

// discardedResults lists the calls whose result is assigned to a plain name
// that is assigned again before anything reads it: `x = f()` as a statement
// of a function's or the module's body (in no branch, loop, try or with),
// followed in that body, with no statement that mentions x in between, by
// another plain assignment of x whose value does not mention x. The result
// is then used by nothing: it is not returned, passed, stored or awaited.
// Any doubt keeps a call out: a name a nested function or class mentions, a
// Python global or nonlocal name, an exported JavaScript declaration, a call
// that is not the whole value.
func discardedResults(root *sitter.Node, src []byte) []ValueBinding {
	var out []ValueBinding
	// assigned is the name and value of a plain assignment statement, nil for any other.
	assigned := func(st *sitter.Node) (name, value *sitter.Node) {
		switch st.Type() {
		case "expression_statement":
			if st.NamedChildCount() != 1 {
				return nil, nil
			}
			a := st.NamedChild(0)
			if a.Type() != "assignment" && a.Type() != nodeAssignmentExpression {
				return nil, nil
			}
			if op := a.ChildByFieldName("operator"); op != nil && op.Content(src) != "=" {
				return nil, nil
			}
			name, value = a.ChildByFieldName("left"), a.ChildByFieldName("right")
		case "lexical_declaration", "variable_declaration":
			if st.NamedChildCount() != 1 || st.NamedChild(0).Type() != nodeVariableDeclarator {
				return nil, nil
			}
			name, value = st.NamedChild(0).ChildByFieldName("name"), st.NamedChild(0).ChildByFieldName("value")
		}
		if name == nil || value == nil || name.Type() != goNodeIdentifier {
			return nil, nil
		}
		return name, value
	}
	var mentions func(n *sitter.Node, name string) bool
	mentions = func(n *sitter.Node, name string) bool {
		if n == nil {
			return false
		}
		switch n.Type() {
		case goNodeIdentifier, "shorthand_property_identifier", "shorthand_property_identifier_pattern":
			return n.Content(src) == name
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			if mentions(n.NamedChild(i), name) {
				return true
			}
		}
		return false
	}
	// shared are the names of a body that code outside its own statements may read or write.
	var shared func(n *sitter.Node, inner bool, names map[string]bool)
	shared = func(n *sitter.Node, inner bool, names map[string]bool) {
		switch kind := n.Type(); {
		case kind == "global_statement" || kind == "nonlocal_statement" || kind == "export_statement":
			inner = true
		case inner && (kind == goNodeIdentifier || kind == "shorthand_property_identifier"):
			names[n.Content(src)] = true
		case valueScopeKinds[kind]:
			inner = true
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			shared(n.NamedChild(i), inner, names)
		}
	}
	body := func(block *sitter.Node) {
		names := map[string]bool{}
		for i := 0; i < int(block.NamedChildCount()); i++ {
			shared(block.NamedChild(i), false, names)
		}
		for i := 0; i < int(block.NamedChildCount()); i++ {
			name, value := assigned(block.NamedChild(i))
			if name == nil || names[name.Content(src)] {
				continue
			}
			if k := value.Type(); k != "call" && k != "call_expression" && k != "new_expression" {
				continue
			}
			id := name.Content(src)
			for j := i + 1; j < int(block.NamedChildCount()); j++ {
				next := block.NamedChild(j)
				if !mentions(next, id) {
					continue
				}
				if again, v := assigned(next); again != nil && again.Content(src) == id && !mentions(v, id) {
					out = append(out, ValueBinding{
						Name: id, Kind: ValueDiscarded, Line: int(value.StartPoint().Row) + 1, Col: int(value.StartPoint().Column) + 1,
					})
				}
				break
			}
		}
	}
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		switch n.Type() {
		case "module", "program":
			body(n)
		default:
			if k := n.Type(); valueScopeKinds[k] && k != "class_definition" && k != "class_declaration" && k != "class" {
				if b := n.ChildByFieldName("body"); b != nil && (b.Type() == "block" || b.Type() == "statement_block") {
					body(b)
				}
			}
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i))
		}
	}
	walk(root)
	return out
}

// valueAssigned marks, while collecting, a JavaScript assignment without a
// declaration (linkNodeAssignments settles it).
const valueAssigned = "assigned"

// literalNames keeps the writes of the names some assignment gives a literal,
// and the unnamed literals.
func literalNames(all []ValueBinding) []ValueBinding {
	held := map[string]bool{"": true}
	for i := range all {
		if all[i].Text != "" || all[i].Kind == valueAssigned {
			held[all[i].Name] = held[all[i].Name] || all[i].Text != ""
		}
	}
	named := false
	for name, has := range held {
		named = named || name != "" && has
	}
	out := all[:0]
	for _, b := range all {
		switch {
		case b.Kind == ValueScope:
			if named { // scopes place a call among the writes of a name
				out = append(out, b)
			}
		case held[b.Name] && (b.Name != "" || b.Text != ""):
			out = append(out, b)
		}
	}
	return out
}

// linkNodeAssignments reads a JavaScript `x = v` as an assignment of the x
// its own function declares, else as a write of an outer variable.
func linkNodeAssignments(all []ValueBinding) []ValueBinding {
	type scope struct {
		name       string
		start, end int
	}
	declared := map[scope]bool{}
	for _, b := range all {
		if b.Kind == "" {
			declared[scope{b.Name, b.FuncStart, b.FuncEnd}] = true
		}
	}
	for i := range all {
		if b := &all[i]; b.Kind == valueAssigned {
			b.Kind = ""
			if !declared[scope{b.Name, b.FuncStart, b.FuncEnd}] {
				b.Kind, b.Text = ValueMutated, ""
			}
		}
	}
	return all
}

// valueRoot is the plain name a member or subscript expression starts at
// (`x` of `x.a[b]`); nil for anything else, a plain name included.
func valueRoot(n *sitter.Node) *sitter.Node {
	depth := 0
	for n != nil {
		switch n.Type() {
		case "attribute", "member_expression", "subscript_expression":
			n = n.ChildByFieldName("object")
		case "subscript":
			n = n.ChildByFieldName("value")
		case goNodeIdentifier:
			if depth == 0 {
				return nil
			}
			return n
		default:
			return nil
		}
		depth++
	}
	return nil
}

// patternIdentifiers are the names a binding pattern binds: a parameter
// list, a destructuring pattern, a tuple target.
func patternIdentifiers(n *sitter.Node) []*sitter.Node {
	if n == nil {
		return nil
	}
	switch n.Type() {
	case goNodeIdentifier, "shorthand_property_identifier_pattern":
		return []*sitter.Node{n}
	case "default_parameter", "typed_default_parameter":
		return patternIdentifiers(n.ChildByFieldName("name"))
	case "assignment_pattern", "object_assignment_pattern":
		return patternIdentifiers(n.ChildByFieldName("left"))
	case "pair_pattern":
		return patternIdentifiers(n.ChildByFieldName("value"))
	case "required_parameter", "optional_parameter":
		return patternIdentifiers(n.ChildByFieldName("pattern"))
	case "typed_parameter":
		if n.NamedChildCount() > 0 {
			return patternIdentifiers(n.NamedChild(0))
		}
		return nil
	case "parameters", "lambda_parameters", "formal_parameters", "pattern_list", "tuple_pattern", "list_pattern", "list_splat_pattern",
		"dictionary_splat_pattern", "object_pattern", "array_pattern", "rest_pattern", "as_pattern_target", "parenthesized_expression":
		var out []*sitter.Node
		for i := 0; i < int(n.NamedChildCount()); i++ {
			out = append(out, patternIdentifiers(n.NamedChild(i))...)
		}
		return out
	}
	return nil
}

// unwrapValueCast reads a TypeScript `as`/`satisfies` cast as its operand.
func unwrapValueCast(n *sitter.Node) *sitter.Node {
	for n.Type() == "as_expression" || n.Type() == "satisfies_expression" || n.Type() == "parenthesized_expression" {
		if n.NamedChildCount() == 0 {
			break
		}
		n = n.NamedChild(0)
	}
	return n
}

// enclosingFunctionKeyAt is the key of the innermost function whose span
// holds line:col (columns only when the span records them), else fallback.
func enclosingFunctionKeyAt(functions []FunctionDecl, line, col int, fallback string) string {
	key := fallback
	bestLine, bestCol := 0, 0
	for i := range functions {
		fn := &functions[i]
		if fn.ID.Name == moduleInitMethodName && fn.ID.Type == "" {
			continue
		}
		if line < fn.StartLine || line > fn.EndLine {
			continue
		}
		if fn.StartCol > 0 && ((line == fn.StartLine && col < fn.StartCol) || (line == fn.EndLine && fn.EndCol > 0 && col >= fn.EndCol)) {
			continue
		}
		if fn.StartLine > bestLine || (fn.StartLine == bestLine && fn.StartCol > bestCol) {
			key, bestLine, bestCol = fn.ID.String(), fn.StartLine, fn.StartCol
		}
	}
	return key
}
