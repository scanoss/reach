// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"strconv"
	"strings"
)

// Java value sets: a call such as Mac.getInstance(x) is named only when x
// resolves, and three common shapes leave x a finite set of strings rather
// than one literal:
//
//   - a getter returning a field its class's constructor sets from a
//     parameter, read on an object whose every construction the code holds:
//     a subclass passes the value up through super(...) and static factories
//     build the subclass with literals (getJcaName() inside MacSigner);
//   - an accessor of an enum returning a field each constant sets from a
//     literal argument, read on a receiver that may be any constant
//     (alg.getJcaName() for an `Alg alg`);
//   - a string concatenation whose every operand is such a set or a literal
//     ("PBKDF2With" + prf.getName()).
//
// foldJavaValueSets rewrites such a node into the value when the set holds
// one, and otherwise into a node with no sources whose MayValues are the
// sorted set, MayValuesExhaustive. Anything unknown (a construction passing a
// value the fold cannot resolve, a class code outside the graph may build or
// subclass, an override, a set over the caps) leaves the node as parsed.
//
// Constructors overloaded by arity are keyed by their parameter types, while
// a construction or a this(...)/super(...) call names only its arity: such a
// call counts for every constructor of that arity. That can only add values,
// never drop one, so the set stays complete.

const (
	// maxFieldValueSet bounds the values a field set may hold.
	maxFieldValueSet = 64
	// maxConcatValueSet bounds the strings a concatenation may yield, the
	// product of its operands' sets.
	maxConcatValueSet = 16
	// maxJavaSuperChain bounds the classes walked up from a receiver type to
	// the one declaring the getter.
	maxJavaSuperChain = 16
)

// foldJavaValueSets runs once every file is parsed and every constant and
// constructor getter is folded (foldConstructorGetters, foldNamedValues).
func foldJavaValueSets(graph *CallGraph) {
	if graph == nil {
		return
	}
	idx := newJavaValueSetIndex(graph)
	for _, fn := range graph.Functions {
		fn.ReturnSources = idx.fold(fn, fn.ReturnSources)
		for i := range fn.Calls {
			for j, sources := range fn.Calls[i].ArgumentSources {
				fn.Calls[i].ArgumentSources[j] = idx.fold(fn, sources)
			}
		}
		if fn.InferredReturn != nil {
			fn.InferredReturn.Provenance = idx.fold(fn, fn.InferredReturn.Provenance)
		}
	}
}

type javaValueSetIndex struct {
	graph *CallGraph
	// ctors lists the constructors each class declares, by class key
	// (Package + "." + Type).
	ctors map[string][]*FunctionDecl
	// subclasses lists the source types whose extends clause may name each
	// type, by type key.
	subclasses map[string][]string
	// constructions lists, by constructor key, the calls that build its class
	// (`new X(...)`, X::new) with the function they are made in.
	constructions map[string][]javaConstruction
	// enumConstants lists the constants of each source enum, by enum key.
	enumConstants map[string][]string
	fieldSets     map[string]javaValueSet
	// sourceTypes holds every type the graph declares a member of, by key.
	sourceTypes map[string]bool
}

// javaConstruction is a call that builds a class, with its arguments as the
// pass found them: the fold rewrites calls in place, in map order, so reading
// them live would make one set depend on which function was folded first.
type javaConstruction struct {
	astKind   string
	arguments [][]SourceNode
}

func cloneJavaSourceNodes(nodes []SourceNode) []SourceNode {
	if nodes == nil {
		return nil
	}
	out := make([]SourceNode, len(nodes))
	for i := range nodes {
		out[i] = nodes[i]
		out[i].SourceNodes = cloneJavaSourceNodes(nodes[i].SourceNodes)
		out[i].MayValues = slices.Clone(nodes[i].MayValues)
		out[i].concat = nil
	}
	return out
}

type javaValueSet struct {
	values []string
	ok     bool
}

func newJavaValueSetIndex(graph *CallGraph) *javaValueSetIndex {
	idx := &javaValueSetIndex{
		graph:         graph,
		ctors:         make(map[string][]*FunctionDecl),
		subclasses:    make(map[string][]string),
		constructions: make(map[string][]javaConstruction),
		enumConstants: make(map[string][]string),
		fieldSets:     make(map[string]javaValueSet),
		sourceTypes:   make(map[string]bool),
	}
	for typ := range graph.SourceSupertypes {
		idx.sourceTypes[typ] = true
	}
	for _, fn := range graph.Functions {
		idx.sourceTypes[javaTypeKey(fn.ID.Package, fn.ID.Type)] = true
		if strings.HasPrefix(fn.ID.Name, constructorMethodName+"#") {
			key := javaTypeKey(fn.ID.Package, fn.ID.Type)
			idx.ctors[key] = append(idx.ctors[key], fn)
			if fn.javaCtorCall != nil {
				for i := range fn.javaCtorCall.arguments {
					fn.javaCtorCall.arguments[i] = foldNamedValueNodes(fn.javaCtorCall.arguments[i], graph.NamedValues)
				}
			}
		}
		for i := range fn.Calls {
			call := &fn.Calls[i]
			if call.ASTKind == "explicit_constructor_invocation" || !strings.HasPrefix(call.Callee.Name, constructorMethodName+"#") {
				continue
			}
			key := call.Callee.String()
			site := javaConstruction{astKind: call.ASTKind, arguments: make([][]SourceNode, len(call.ArgumentSources))}
			for j := range call.ArgumentSources {
				site.arguments[j] = cloneJavaSourceNodes(call.ArgumentSources[j])
			}
			idx.constructions[key] = append(idx.constructions[key], site)
		}
	}
	for _, list := range idx.ctors {
		slices.SortFunc(list, func(a, b *FunctionDecl) int { return strings.Compare(a.ID.String(), b.ID.String()) })
	}
	for typ, bases := range graph.SourceSupertypes {
		for _, base := range bases {
			for _, alt := range strings.Split(base, "|") {
				if alt != "" && !slices.Contains(idx.subclasses[alt], typ) {
					idx.subclasses[alt] = append(idx.subclasses[alt], typ)
				}
			}
		}
	}
	for key := range graph.NamedValues {
		rest, ok := strings.CutSuffix(key, ".name()")
		if !ok {
			continue
		}
		dot := strings.LastIndex(rest, ".")
		if dot <= 0 {
			continue
		}
		enum, constant := rest[:dot], rest[dot+1:]
		if !slices.Contains(idx.enumConstants[enum], constant) {
			idx.enumConstants[enum] = append(idx.enumConstants[enum], constant)
		}
	}
	return idx
}

func javaTypeKey(pkg, typ string) string {
	if pkg == "" {
		return typ
	}
	return pkg + "." + typ
}

// fold rewrites nodes, children first, inside fn.
func (idx *javaValueSetIndex) fold(fn *FunctionDecl, nodes []SourceNode) []SourceNode {
	for i := range nodes {
		node := &nodes[i]
		node.SourceNodes = idx.fold(fn, node.SourceNodes)
		if node.concat != nil {
			operands := node.concat
			node.concat = nil
			if folded, ok := idx.foldConcatenation(fn, operands, node.Value); ok {
				folded.Flow = node.Flow
				*node = folded
				continue
			}
		}
		if values, field, ok := idx.getterValues(fn, node); ok {
			*node = javaValueSetNode(true, node.Value, field, values, node.Flow)
		}
	}
	return nodes
}

// javaValueSetNode is the node a fold of values gives. One value takes the
// shape a folded constant has: FIELD{VALUE} for a getter, a VALUE for a
// concatenation (fromGetter false). Several take an EXPRESSION with no
// sources whose MayValues are the set: not a FIELD or VARIABLE, which a card
// constraint reads as a variable OpenGrep constant-propagates, since OpenGrep
// propagates neither a getter nor a concatenation with one.
func javaValueSetNode(fromGetter bool, expr string, field SourceNode, values []string, flow *SourceFlow) SourceNode {
	if len(values) == 1 {
		if !fromGetter {
			return SourceNode{Type: sourceNodeValue, Value: values[0], Flow: flow}
		}
		return SourceNode{Type: sourceNodeField, Name: expr, DeclaredType: field.DeclaredType, Location: field.Location,
			SourceNodes: []SourceNode{{Type: sourceNodeValue, Value: values[0]}}, Flow: flow}
	}
	return SourceNode{Type: sourceNodeExpression, Value: expr, DeclaredType: field.DeclaredType, Location: field.Location,
		MayValues: values, MayValuesExhaustive: true, Flow: flow}
}

// exactJavaStrings is the set of string literals nodes always hold: one node
// that is a literal, a variable or field with one such source, or an
// exhaustive set.
func exactJavaStrings(nodes []SourceNode) ([]string, bool) {
	if len(nodes) != 1 {
		return nil, false
	}
	node := &nodes[0]
	if node.runtime != nil {
		return nil, false
	}
	switch {
	case node.Type == sourceNodeValue:
		if !isJavaStringConstant(node.Value) {
			return nil, false
		}
		return []string{node.Value}, true
	case node.MayValuesExhaustive && len(node.MayValues) > 0 && len(node.SourceNodes) == 0:
		for _, v := range node.MayValues {
			if !isJavaStringConstant(v) {
				return nil, false
			}
		}
		return node.MayValues, true
	case node.Type == sourceNodeField || node.Type == sourceNodeVariable:
		return exactJavaStrings(node.SourceNodes)
	}
	return nil, false
}

func isJavaStringConstant(v string) bool {
	return len(v) >= 2 && strings.HasPrefix(v, `"`) && strings.HasSuffix(v, `"`) && !strings.HasPrefix(v, `"""`) &&
		splitJavaConcatenation(v) == nil
}

// foldConcatenation folds the operands of a concatenation, each to its set of
// strings, into the product, capped at maxConcatValueSet.
func (idx *javaValueSetIndex) foldConcatenation(fn *FunctionDecl, operands [][]SourceNode, expr string) (SourceNode, bool) {
	sets := make([][]string, len(operands))
	size := 1
	for i, operand := range operands {
		operand = foldConstructorGetterNodes(idx.graph, operand)
		operand = foldNamedValueNodes(operand, idx.graph.NamedValues)
		operand = idx.fold(fn, operand)
		values, ok := exactJavaStrings(operand)
		if !ok {
			return SourceNode{}, false
		}
		sets[i] = values
		size *= len(values)
		if size > maxConcatValueSet {
			return SourceNode{}, false
		}
	}
	product := []string{""}
	for _, set := range sets {
		next := make([]string, 0, len(product)*len(set))
		for _, prefix := range product {
			for _, v := range set {
				next = append(next, prefix+v[1:len(v)-1])
			}
		}
		product = next
	}
	values := make([]string, 0, len(product))
	for _, v := range product {
		if quoted := `"` + v + `"`; !slices.Contains(values, quoted) {
			values = append(values, quoted)
		}
	}
	slices.Sort(values)
	return javaValueSetNode(false, expr, SourceNode{}, values, nil), true
}

// getterValues resolves a call of a no-argument method on a receiver of a
// known class to the values the method's field holds.
func (idx *javaValueSetIndex) getterValues(fn *FunctionDecl, node *SourceNode) ([]string, SourceNode, bool) {
	if node.Type != sourceNodeCallResult || node.CallTarget == nil || node.runtime != nil {
		return nil, SourceNode{}, false
	}
	target := *node.CallTarget
	method, isGetter := strings.CutSuffix(target.Name, "#0")
	if !isGetter || target.Type == "" || method == constructorMethodName || !javaReceiverIs(fn, node, target, method) {
		return nil, SourceNode{}, false
	}
	typeKey := idx.receiverTypeKey(fn, node, target)
	if constants := idx.enumConstants[typeKey]; len(constants) > 0 {
		values, ok := idx.enumAccessorValues(typeKey, constants, method)
		return values, SourceNode{DeclaredType: javaStringType}, ok
	}
	return idx.fieldValues(typeKey, target.Name)
}

// receiverTypeKey is the class key of target's type. A type nested in a class
// and named by its simple name inside that class reaches the call's target
// without its enclosing class (pkg.Kdf for pkg.Encoder.Kdf): when target's key
// is no source class, the one source class the receiver's declared type or
// fn's enclosing classes give that name stands for it.
func (idx *javaValueSetIndex) receiverTypeKey(fn *FunctionDecl, node *SourceNode, target FunctionID) string {
	key := javaTypeKey(target.Package, target.Type)
	known := func(k string) bool { return len(idx.enumConstants[k]) > 0 || len(idx.ctors[k]) > 0 }
	if known(key) || fn == nil || strings.Contains(target.Type, ".") {
		return key
	}
	var candidates []string
	add := func(k string) {
		if known(k) && !slices.Contains(candidates, k) {
			candidates = append(candidates, k)
		}
	}
	if len(node.SourceNodes) == 1 && node.SourceNodes[0].Type == sourceNodeParameter {
		if i := node.SourceNodes[0].ParameterIndex; i >= 0 && i < len(fn.Parameters) {
			for _, alt := range strings.Split(fn.Parameters[i].QualifiedType, "|") {
				if strings.HasSuffix(alt, "."+target.Type) {
					add(alt)
				}
			}
		}
	}
	if fn.ID.Package == target.Package {
		for outer := fn.ID.Type; outer != ""; {
			add(javaTypeKey(fn.ID.Package, outer+"."+target.Type))
			dot := strings.LastIndexAny(outer, ".$")
			if dot < 0 {
				break
			}
			outer = outer[:dot]
		}
	}
	if len(candidates) != 1 {
		return key
	}
	return candidates[0]
}

// javaReceiverIs reports that the call node stands for is made on an object
// whose static type is target's: this, implicit or written, inside target's
// own class, or a parameter, local or field declared with that type.
func javaReceiverIs(fn *FunctionDecl, node *SourceNode, target FunctionID, method string) bool {
	if len(node.SourceNodes) == 0 {
		expr := strings.TrimSpace(node.Value)
		return (expr == method+"()" || expr == "this."+method+"()") && fn != nil && !fn.Static &&
			fn.ID.Package == target.Package && fn.ID.Type == target.Type
	}
	if len(node.SourceNodes) != 1 {
		return false
	}
	recv := &node.SourceNodes[0]
	switch recv.Type {
	case sourceNodeParameter, sourceNodeVariable, sourceNodeField:
	default:
		return false
	}
	declared := strings.TrimSpace(recv.DeclaredType)
	expr := strings.TrimSpace(node.Value)
	if recv.Type == sourceNodeField {
		expr = strings.TrimPrefix(expr, "this.")
	}
	return recv.Name != "" && expr == recv.Name+"."+method+"()" &&
		(declared == target.Type || declared == javaTypeKey(target.Package, target.Type))
}

// enumAccessorValues is the set an accessor of an enum yields over its
// constants: each constant's recorded value (recordJavaEnumGetters), all of
// them recorded. A constant passing null puts null in the set.
func (idx *javaValueSetIndex) enumAccessorValues(enum string, constants []string, method string) ([]string, bool) {
	var values []string
	for _, constant := range constants {
		ref := &nameRef{tiers: [][]string{{enum + "." + constant + "." + method + "()"}}}
		value, ok := resolveNamedValue(idx.graph.NamedValues, ref, 0, nil)
		if !ok || !isJavaStringConstant(value.Value) && value.Value != javaNullLiteral {
			return nil, false
		}
		if !slices.Contains(values, value.Value) {
			values = append(values, value.Value)
		}
	}
	if len(values) == 0 || len(values) > maxFieldValueSet {
		return nil, false
	}
	slices.Sort(values)
	return values, true
}

// fieldValues is the set the getter method of class typeKey yields on any
// object whose class is typeKey or a subclass: the method returns a field its
// declaring class's constructor sets from a parameter, and every construction
// of those classes the code holds fills that parameter, through this(...)
// and super(...) chains, with a resolved string. The classes must not be
// constructible or subclassable from outside the graph (no public or
// protected constructor), and none of them may override the method.
func (idx *javaValueSetIndex) fieldValues(typeKey, method string) ([]string, SourceNode, bool) {
	cacheKey := typeKey + "\x00" + method
	if cached, ok := idx.fieldSets[cacheKey]; ok {
		if !cached.ok {
			return nil, SourceNode{}, false
		}
		return cached.values, idx.fieldOf(typeKey, method), true
	}
	idx.fieldSets[cacheKey] = javaValueSet{}
	values, ok := idx.computeFieldValues(typeKey, method)
	idx.fieldSets[cacheKey] = javaValueSet{values: values, ok: ok}
	if !ok {
		return nil, SourceNode{}, false
	}
	return values, idx.fieldOf(typeKey, method), true
}

// fieldOf is the FIELD node the getter returns, for the folded node's
// declared type and location.
func (idx *javaValueSetIndex) fieldOf(typeKey, method string) SourceNode {
	owner, decl := idx.declaringClass(typeKey, method)
	if owner == "" || len(decl.ReturnSources) != 1 {
		return SourceNode{}
	}
	field := decl.ReturnSources[0]
	loc := field.Location
	if len(field.SourceNodes) == 1 {
		loc = field.SourceNodes[0].Location
	}
	return SourceNode{Name: field.Name, DeclaredType: field.DeclaredType, Location: loc}
}

func (idx *javaValueSetIndex) computeFieldValues(typeKey, method string) ([]string, bool) {
	owner, getter := idx.declaringClass(typeKey, method)
	if owner == "" {
		return nil, false
	}
	subtree, ok := idx.closedSubtree(typeKey, method)
	if !ok {
		return nil, false
	}
	var assigning *FunctionDecl
	var param SourceNode
	for _, ctor := range idx.ctors[owner] {
		if _, p, ok := constructorFieldParameter(getter, ctor); ok {
			if assigning != nil {
				return nil, false
			}
			assigning, param = ctor, p
		}
	}
	if assigning == nil {
		return nil, false
	}
	// Any other constructor of the declaring class must hand over to another
	// one, or it could leave the field unset.
	for _, ctor := range idx.ctors[owner] {
		if ctor != assigning && (ctor.javaCtorCall == nil || ctor.javaCtorCall.keyword != javaThisKeyword) {
			return nil, false
		}
	}
	relevant, ok := idx.relevantConstructors(subtree)
	if !ok {
		return nil, false
	}
	w := &javaCtorWalk{idx: idx, subtree: subtree, relevant: relevant, memo: make(map[string]javaValueSet)}
	values, ok := w.parameterValues(assigning, param.ParameterIndex)
	if !ok || len(values) == 0 || len(values) > maxFieldValueSet {
		return nil, false
	}
	values = slices.Clone(values)
	slices.Sort(values)
	return values, true
}

// declaringClass walks up from typeKey to the first class declaring method,
// following the superclass the source names.
func (idx *javaValueSetIndex) declaringClass(typeKey, method string) (string, *FunctionDecl) {
	for cur, steps := typeKey, 0; cur != "" && steps < maxJavaSuperChain; steps++ {
		if decl := idx.graph.Functions[idx.memberKey(cur, method)]; decl != nil {
			return cur, decl
		}
		next, ok := idx.superclassOf(cur)
		if !ok {
			return "", nil
		}
		cur = next
	}
	return "", nil
}

// memberKey is the function key of member on the class typeKey names.
func (idx *javaValueSetIndex) memberKey(typeKey, member string) string {
	if ctors := idx.ctors[typeKey]; len(ctors) > 0 {
		return FunctionID{Package: ctors[0].ID.Package, Type: ctors[0].ID.Type, Name: member}.String()
	}
	dot := strings.LastIndex(typeKey, ".")
	if dot < 0 {
		return FunctionID{Type: typeKey, Name: member}.String()
	}
	// A type with no constructor of its own: try each package/type split.
	for i := dot; i > 0; i = strings.LastIndex(typeKey[:i], ".") {
		id := FunctionID{Package: typeKey[:i], Type: typeKey[i+1:], Name: member}
		if idx.graph.Functions[id.String()] != nil {
			return id.String()
		}
	}
	return FunctionID{Package: typeKey[:dot], Type: typeKey[dot+1:], Name: member}.String()
}

// superclassOf is the source class typeKey's extends clause names: the first
// base, when one of its readings is a source class with a declared
// constructor. Empty when there is none (an interface first, a class outside
// the graph); ok is false when two readings are such classes.
func (idx *javaValueSetIndex) superclassOf(typeKey string) (string, bool) {
	bases := idx.graph.SourceSupertypes[typeKey]
	if len(bases) == 0 {
		return "", true
	}
	match := ""
	for _, alt := range strings.Split(bases[0], "|") {
		if len(idx.ctors[alt]) == 0 {
			continue
		}
		if match != "" && match != alt {
			return "", false
		}
		match = alt
	}
	return match, true
}

// closedSubtree is typeKey and every source class below it, when none of
// them overrides method and none can be built or subclassed from code the
// graph does not hold: each declares its constructors, none public or
// protected, or is anonymous.
func (idx *javaValueSetIndex) closedSubtree(typeKey, method string) (map[string]bool, bool) {
	subtree := map[string]bool{typeKey: true}
	queue := []string{typeKey}
	for len(queue) > 0 {
		cur := queue[0]
		queue = queue[1:]
		if cur != typeKey && idx.graph.Functions[idx.memberKey(cur, method)] != nil {
			return nil, false
		}
		if !javaAnonymousType(cur) {
			ctors := idx.ctors[cur]
			if len(ctors) == 0 {
				return nil, false
			}
			for _, ctor := range ctors {
				if ctor.Visibility == VisibilityPublic || ctor.Visibility == VisibilityProtected {
					return nil, false
				}
			}
		}
		for _, sub := range idx.subclasses[cur] {
			if !subtree[sub] {
				subtree[sub] = true
				queue = append(queue, sub)
			}
		}
	}
	return subtree, true
}

// mayReceive reports that a call passing args, which names its target only by
// arity, may run ctor: false when an argument is a string literal and the
// parameter's type is a class the graph declares, which String, a final JDK
// class, cannot be or extend.
func (idx *javaValueSetIndex) mayReceive(ctor *FunctionDecl, args [][]SourceNode) bool {
	for i, arg := range args {
		if i >= len(ctor.Parameters) || len(arg) != 1 || arg[0].Type != sourceNodeValue || !isJavaStringConstant(arg[0].Value) {
			continue
		}
		param := ctor.Parameters[i]
		readings := strings.Split(param.QualifiedType, "|")
		if param.QualifiedType == "" {
			readings = []string{javaTypeKey(ctor.ID.Package, param.Type)}
		}
		for _, reading := range readings {
			if idx.sourceTypes[reading] {
				return false
			}
		}
	}
	return true
}

// constructorsOfArity is the constructors of class a call with arity
// arguments may run: the one keyed by that arity, or every overload of it.
func (idx *javaValueSetIndex) constructorsOfArity(class string, arity int) []*FunctionDecl {
	name := javaMethodWithArity(constructorMethodName, arity)
	var out []*FunctionDecl
	for _, ctor := range idx.ctors[class] {
		if ctor.ID.Name == name || strings.HasPrefix(ctor.ID.Name, name+"$") {
			out = append(out, ctor)
		}
	}
	return out
}

// javaAnonymousType reports a type named Outer$N, an anonymous class: only
// its creation builds it, and that creation is a call of its superclass's
// constructor.
func javaAnonymousType(typeKey string) bool {
	dollar := strings.LastIndex(typeKey, "$")
	if dollar < 0 || dollar == len(typeKey)-1 {
		return false
	}
	for _, r := range typeKey[dollar+1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// relevantConstructors is every constructor that runs while an object of a
// subtree class is built: the subtree's own, and those their this(...) and
// super(...) calls (an implicit super() included) reach. A call the fold
// cannot place leaves the set unknown.
func (idx *javaValueSetIndex) relevantConstructors(subtree map[string]bool) (map[string]bool, bool) {
	relevant := make(map[string]bool)
	var queue []*FunctionDecl
	for class := range subtree {
		for _, ctor := range idx.ctors[class] {
			relevant[ctor.ID.String()] = true
			queue = append(queue, ctor)
		}
	}
	for len(queue) > 0 {
		ctor := queue[0]
		queue = queue[1:]
		if ctor.javaVariadic {
			return nil, false
		}
		targets, ok := idx.invocationTargets(ctor)
		if !ok {
			return nil, false
		}
		for _, target := range targets {
			if key := target.ID.String(); !relevant[key] {
				relevant[key] = true
				queue = append(queue, target)
			}
		}
	}
	return relevant, true
}

// invocationTargets is the constructors ctor's this(...) or super(...) may
// call, or for a body with neither the superclass's no-argument constructor.
// No targets with ok is a call that leaves the graph's classes (a superclass
// outside it); !ok is a call the fold cannot place.
func (idx *javaValueSetIndex) invocationTargets(ctor *FunctionDecl) ([]*FunctionDecl, bool) {
	class := javaTypeKey(ctor.ID.Package, ctor.ID.Type)
	call := ctor.javaCtorCall
	owner, arity := class, 0
	if call != nil {
		arity = len(call.arguments)
	}
	if call == nil || call.keyword == javaSuperKeyword {
		super, ok := idx.superclassOf(class)
		if !ok {
			return nil, false
		}
		if super == "" {
			return nil, true
		}
		owner = super
	}
	targets := idx.constructorsOfArity(owner, arity)
	for _, target := range targets {
		if target.javaVariadic {
			return nil, false
		}
	}
	return targets, len(targets) > 0
}

// javaCtorWalk resolves the values constructor parameters receive over the
// constructions of a subtree.
type javaCtorWalk struct {
	idx      *javaValueSetIndex
	subtree  map[string]bool
	relevant map[string]bool
	memo     map[string]javaValueSet
}

// parameterValues is the set of strings parameter index of ctor receives:
// from each construction of a subtree class calling ctor, and from each
// this(...) or super(...) of a relevant constructor that calls it.
func (w *javaCtorWalk) parameterValues(ctor *FunctionDecl, index int) ([]string, bool) {
	key := ctor.ID.String() + "\x00" + strconv.Itoa(index)
	if cached, ok := w.memo[key]; ok {
		return cached.values, cached.ok
	}
	w.memo[key] = javaValueSet{} // a cycle resolves to unknown
	values, ok := w.collect(ctor, index)
	if ok && len(values) > maxFieldValueSet {
		values, ok = nil, false
	}
	w.memo[key] = javaValueSet{values: values, ok: ok}
	return values, ok
}

func (w *javaCtorWalk) collect(ctor *FunctionDecl, index int) ([]string, bool) {
	var values []string
	add := func(vs []string) {
		for _, v := range vs {
			if !slices.Contains(values, v) {
				values = append(values, v)
			}
		}
	}
	arity := len(ctor.Parameters)
	if w.subtree[javaTypeKey(ctor.ID.Package, ctor.ID.Type)] {
		sites := w.idx.constructions[ctor.ID.String()]
		if plain, _, overloaded := strings.Cut(ctor.ID.Name, "$"); overloaded {
			id := ctor.ID
			id.Name = plain
			sites = append(slices.Clip(sites), w.idx.constructions[id.String()]...)
		}
		for _, site := range sites {
			if site.astKind != "object_creation_expression" || len(site.arguments) != arity || index >= arity {
				return nil, false
			}
			if !w.idx.mayReceive(ctor, site.arguments) {
				continue
			}
			vs, ok := exactJavaStrings(site.arguments[index])
			if !ok {
				return nil, false
			}
			add(vs)
		}
	}
	for key := range w.relevant {
		caller := w.idx.graph.Functions[key]
		if caller == nil || caller.javaCtorCall == nil {
			continue
		}
		if targets, _ := w.idx.invocationTargets(caller); !slices.Contains(targets, ctor) {
			continue
		}
		args := caller.javaCtorCall.arguments
		if !w.idx.mayReceive(ctor, args) {
			continue
		}
		if index >= len(args) {
			return nil, false
		}
		if vs, ok := exactJavaStrings(args[index]); ok {
			add(vs)
			continue
		}
		if len(args[index]) != 1 || args[index][0].Type != sourceNodeParameter {
			return nil, false
		}
		p := args[index][0]
		if p.ParameterIndex < 0 || p.ParameterIndex >= len(caller.Parameters) || caller.Parameters[p.ParameterIndex].Name != p.Name {
			return nil, false
		}
		vs, ok := w.parameterValues(caller, p.ParameterIndex)
		if !ok {
			return nil, false
		}
		add(vs)
	}
	return values, true
}

// splitJavaConcatenation returns the operands of expr when it is a chain of
// `+` at its top level with no other operator there, else nil. Literals,
// parentheses, brackets and braces are skipped whole.
func splitJavaConcatenation(expr string) []string {
	expr = strings.TrimSpace(expr)
	var operands []string
	depth, start := 0, 0
	for i := 0; i < len(expr); i++ {
		c := expr[i]
		switch c {
		case '"', '\'':
			end := javaLiteralEnd(expr, i)
			if end < 0 {
				return nil
			}
			i = end
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
			if depth < 0 {
				return nil
			}
		case '+':
			if depth > 0 {
				continue
			}
			if i+1 < len(expr) && expr[i+1] == '+' || i+1 < len(expr) && expr[i+1] == '=' {
				return nil
			}
			operand := strings.TrimSpace(expr[start:i])
			if operand == "" {
				return nil
			}
			operands = append(operands, operand)
			start = i + 1
		case '?', ':', '-', '*', '/', '%', '<', '>', '=', '&', '|', '^', '!', '~':
			if depth == 0 {
				return nil
			}
		}
	}
	if depth != 0 || len(operands) == 0 {
		return nil
	}
	last := strings.TrimSpace(expr[start:])
	if last == "" {
		return nil
	}
	return append(operands, last)
}

// javaLiteralEnd is the index of the quote closing the string or character
// literal opening at i, or -1. A text block is not split.
func javaLiteralEnd(expr string, i int) int {
	quote := expr[i]
	if quote == '"' && strings.HasPrefix(expr[i:], `"""`) {
		return -1
	}
	for j := i + 1; j < len(expr); j++ {
		switch expr[j] {
		case '\\':
			j++
		case quote:
			return j
		}
	}
	return -1
}
