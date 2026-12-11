// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "strings"

// stitch_rust_typed_receivers.go types the receiver of a Rust method call
// the project's graph left untyped, from what the dependency that built the
// value declares it returns:
//
//	let mut client = Client::builder().redirect(policy); // ClientBuilder
//	client = client.gzip(true);                          // ClientBuilder
//	let client = client.build()?;                        // Client
//	client.execute(request)?;                            // Client::execute
//
// The project's parser sees no dependency source, so it cannot say what
// `Client::builder()` returns: it keys the next link on the type the chain
// started from (`(Client).redirect`, which nothing declares) and every call
// on `client` in the caller's own module (`app.execute`). The stitch holds
// the dependency's graph, and with it the return type each function
// declares, so it follows the value the receiver holds:
//
//   - a chain link's receiver is the link before it, whose text the link's
//     own text begins with (`Client::builder` in `Client::builder().redirect`);
//   - a local's receiver is the value the nearest call before it, in the
//     same function, bound to that local (AssignedVar);
//   - the value's type is the return type its function declares, read
//     through the std wrappers, `?` and `.await` (rustReturnedTypeName), in
//     the module that function is declared in; unwrap, expect and clone keep
//     the type they are called on.
//
// A call whose receiver is typed this way runs the one method of that name
// the type declares: the edge is exact. Two methods, a trait the type only
// names (`Box<dyn Hasher>`), a type two modules declare without the
// declaring module among them, or any step that cannot be typed leaves the
// call as it was: name_only candidates, or none, never a traversed edge.
//
// What the fragment does not carry stays a limit: a local bound by a let
// without a call, a for or match pattern, or a call in an inner block that
// shadows it is not seen, so the nearest call binding before the use is
// taken. The type it gives is trusted only when no other call binding of
// that local types it to a type with a method of the called name.

// rustValueType is a type a Rust function returns: its simple name and the
// module the function is declared in, where the name is written.
type rustValueType struct{ module, name string }

type rustTyped struct {
	typ rustValueType
	ok  bool
}

// rustSameValueMethods return the value they are called on, once
// rustReturnedTypeName has read through the Option or Result holding it.
var rustSameValueMethods = map[string]bool{
	"unwrap": true, "expect": true, "unwrap_or": true, "unwrap_or_else": true, "unwrap_or_default": true,
	"clone": true, "to_owned": true,
}

type rustCallKey struct {
	caller, target string
	line, from, to int
}

type rustReceiverTyper struct {
	resolve         edgeResolver
	calls           []ExternalCall
	byCaller        map[string][]int
	index           map[rustCallKey]int
	opaqueBindings  map[string]map[string][]int // caller -> local -> lines of internal calls binding it
	functionsByNode map[graphNode]*Function
	byMethodArity   map[string][]graphNode
	scope           map[ComponentKey]bool
	traits          map[string]bool
	results         map[int]rustTyped
	visiting        map[int]bool
}

func newRustReceiverTyper(
	resolve edgeResolver,
	fragment Fragment,
	fragments map[ComponentKey]Fragment,
	functionsByNode map[graphNode]*Function,
	byMethodArity map[string][]graphNode,
	scope map[ComponentKey]bool,
) *rustReceiverTyper {
	r := &rustReceiverTyper{
		resolve: resolve, calls: fragment.ExternalCalls,
		byCaller: make(map[string][]int), index: make(map[rustCallKey]int),
		opaqueBindings:  make(map[string]map[string][]int),
		functionsByNode: functionsByNode, byMethodArity: byMethodArity, scope: scope,
		traits: make(map[string]bool), results: make(map[int]rustTyped), visiting: make(map[int]bool),
	}
	for i := range r.calls {
		c := &r.calls[i]
		r.byCaller[c.Caller] = append(r.byCaller[c.Caller], i)
		r.index[rustCallKey{c.Caller, c.TargetSignature, c.CallSite, c.StartCol, c.EndCol}] = i
	}
	for i := range fragment.InternalEdges {
		e := &fragment.InternalEdges[i]
		if e.AssignedVar == "" {
			continue
		}
		if r.opaqueBindings[e.Caller] == nil {
			r.opaqueBindings[e.Caller] = make(map[string][]int)
		}
		r.opaqueBindings[e.Caller][e.AssignedVar] = append(r.opaqueBindings[e.Caller][e.AssignedVar], e.CallSite)
	}
	for key := range scope {
		for _, supers := range fragments[key].Supertypes {
			for _, super := range supers {
				r.traits[simpleTypeName(super)] = true
			}
		}
	}
	return r
}

// targetsOf is the methods an untyped call runs, found from its receiver's
// type; unique when that is one method of one type.
func (r *rustReceiverTyper) targetsOf(e callEdge) (nodes []graphNode, unique bool) {
	i, ok := r.index[rustCallKey{e.caller, e.target, e.callSite, e.startCol, e.endCol}]
	if !ok {
		return nil, false
	}
	n, u := r.typedTargets(i)
	if u && r.calls[i].ReceiverVar != "" {
		recv, _ := r.receiverType(i)
		u = !r.otherBindingDeclares(i, recv, r.calls[i].MethodName)
	}
	return n, u
}

func (r *rustReceiverTyper) typedTargets(i int) ([]graphNode, bool) {
	c := &r.calls[i]
	if c.MethodName == "" {
		return nil, false
	}
	recv, ok := r.receiverType(i)
	if !ok {
		return nil, false
	}
	return r.methodsOn(recv, c.MethodName)
}

// resultType is the type of the value call i returns.
func (r *rustReceiverTyper) resultType(i int) (rustValueType, bool) {
	if done, ok := r.results[i]; ok {
		return done.typ, done.ok
	}
	if r.visiting[i] {
		return rustValueType{}, false
	}
	r.visiting[i] = true
	typ, ok := r.computeResultType(i)
	delete(r.visiting, i)
	r.results[i] = rustTyped{typ, ok}
	return typ, ok
}

func (r *rustReceiverTyper) computeResultType(i int) (rustValueType, bool) {
	c := &r.calls[i]
	targets := r.resolve(callEdge{
		caller: c.Caller, target: c.TargetSignature, targetCanonicalSignature: c.TargetCanonicalSignature,
		resolution: c.Resolution, method: c.MethodName, arity: c.Arity, callSite: c.CallSite,
		receiverVar: c.ReceiverVar, chainID: c.ChainID,
	})
	nodes := targets.nodes
	if len(nodes) == 0 || targets.nameOnly || targets.compatibility {
		nodes, _ = r.typedTargets(i)
	}
	if len(nodes) == 0 {
		if rustSameValueMethods[c.MethodName] {
			return r.receiverType(i)
		}
		return rustValueType{}, false
	}
	var typ rustValueType
	for k, n := range nodes {
		fn := r.functionsByNode[n]
		if fn == nil {
			return rustValueType{}, false
		}
		owner, _, _ := splitFunctionKey(n.Function)
		t := rustValueType{module: functionKeyPackage(n.Function), name: rustReturnedTypeName(fn.ReturnType, owner)}
		if t.name == "" || (k > 0 && t != typ) {
			return rustValueType{}, false
		}
		typ = t
	}
	return typ, true
}

// receiverType is the type of the value call i is a method call on: the
// link before it in its chain, or what its local holds.
func (r *rustReceiverTyper) receiverType(i int) (rustValueType, bool) {
	c := &r.calls[i]
	if c.ReceiverVar != "" {
		if c.TargetSignature != rustCallerLocalKey(c.Caller, c.MethodName) {
			return rustValueType{}, false
		}
		return r.bindingType(i)
	}
	if prev, ok := r.chainPredecessor(i); ok {
		return r.resultType(prev)
	}
	return rustValueType{}, false
}

// bindingType is the type of the value the nearest call before call i, in
// its function, bound to its receiver local. Several calls on that line must
// agree, and a binding by a call into the project itself cannot be typed.
func (r *rustReceiverTyper) bindingType(i int) (rustValueType, bool) {
	c := &r.calls[i]
	line := 0
	var at []int
	for _, j := range r.byCaller[c.Caller] {
		b := &r.calls[j]
		if b.AssignedVar != c.ReceiverVar || b.CallSite >= c.CallSite || b.CallSite < line {
			continue
		}
		if b.CallSite > line {
			line, at = b.CallSite, at[:0]
		}
		at = append(at, j)
	}
	if len(at) == 0 {
		return rustValueType{}, false
	}
	for _, opaque := range r.opaqueBindings[c.Caller][c.ReceiverVar] {
		if opaque >= line && opaque < c.CallSite {
			return rustValueType{}, false
		}
	}
	var typ rustValueType
	for k, j := range at {
		t, ok := r.resultType(j)
		if !ok || (k > 0 && t != typ) {
			return rustValueType{}, false
		}
		typ = t
	}
	return typ, true
}

// otherBindingDeclares reports whether another call binding call i's
// receiver local, anywhere in its function, gives it a type other than typ
// that declares a method of that name: the binding the nearest line gives
// might then not be the one in scope.
func (r *rustReceiverTyper) otherBindingDeclares(i int, typ rustValueType, method string) bool {
	c := &r.calls[i]
	for _, j := range r.byCaller[c.Caller] {
		if r.calls[j].AssignedVar != c.ReceiverVar {
			continue
		}
		if t, ok := r.resultType(j); ok && t != typ {
			if nodes, _ := r.methodsOn(t, method); len(nodes) > 0 {
				return true
			}
		}
	}
	return false
}

// chainPredecessor is the call whose result call i is called on: the link of
// its chain, on its line, whose text followed by one argument list is the
// receiver's text.
func (r *rustReceiverTyper) chainPredecessor(i int) (int, bool) {
	c := &r.calls[i]
	if c.ChainID == "" {
		return 0, false
	}
	receiver, ok := rustReceiverText(c.Raw, c.MethodName)
	if !ok {
		return 0, false
	}
	for _, j := range r.byCaller[c.Caller] {
		p := &r.calls[j]
		if j != i && p.ChainID == c.ChainID && p.CallSite == c.CallSite && p.Raw != "" && rustCallsWith(receiver, p.Raw) {
			return j, true
		}
	}
	return 0, false
}

// rustReceiverText is the receiver of a method call's text (`a.b(x)` of
// `a.b(x).c`), without a trailing `?` or `.await`.
func rustReceiverText(raw, method string) (string, bool) {
	text, ok := strings.CutSuffix(raw, "."+method)
	if !ok {
		return "", false
	}
	for {
		text = strings.TrimRight(text, " \t\r\n")
		if trimmed, cut := strings.CutSuffix(text, "?"); cut {
			text = trimmed
			continue
		}
		if trimmed, cut := strings.CutSuffix(text, ".await"); cut {
			text = trimmed
			continue
		}
		return text, strings.HasSuffix(text, ")")
	}
}

// rustCallsWith reports whether text is a call of the function written fn:
// fn, an optional turbofish and one argument list that ends text.
func rustCallsWith(text, fn string) bool {
	rest, ok := strings.CutPrefix(text, fn)
	if !ok {
		return false
	}
	if strings.HasPrefix(rest, "::<") {
		end := rustClosingIndex(rest[2:], '<', '>')
		if end < 0 {
			return false
		}
		rest = rest[2+end+1:]
	}
	if !strings.HasPrefix(rest, "(") {
		return false
	}
	return rustClosingIndex(rest, '(', ')') == len(rest)-1
}

// rustClosingIndex is the index of the bracket closing the one text opens
// with, -1 when it is not closed.
func rustClosingIndex(text string, open, close byte) int {
	depth := 0
	for k := 0; k < len(text); k++ {
		switch text[k] {
		case open:
			depth++
		case close:
			depth--
			if depth == 0 {
				return k
			}
		}
	}
	return -1
}

// methodsOn is the methods of a name on a type in scope: the type its
// module declares, else the one type of that name. Unique when that is one
// method of a type no type in scope implements as a trait.
func (r *rustReceiverTyper) methodsOn(typ rustValueType, method string) ([]graphNode, bool) {
	var declared, named []graphNode
	owners := make(map[string]bool)
	for _, n := range r.byMethodArity[arityFreeMethodKey(method)] {
		owner, _, ok := splitFunctionKey(n.Function)
		if !ok || !r.scope[n.Component] || simpleTypeName(owner) != typ.name {
			continue
		}
		named = append(named, n)
		owners[n.Component.Purl+"\x00"+owner] = true
		if functionKeyPackage(n.Function) == typ.module {
			declared = append(declared, n)
		}
	}
	nodes := declared
	if len(nodes) == 0 {
		if len(owners) != 1 {
			return named, false
		}
		nodes = named
	}
	if len(nodes) != 1 || r.traits[typ.name] {
		return nodes, false
	}
	if fn := r.functionsByNode[nodes[0]]; fn == nil || fn.Abstract {
		return nodes, false
	}
	return nodes, true
}
