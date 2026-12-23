// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"sort"
	"strconv"
	"strings"
)

const (
	// dispatchHubPrefix prefixes the Name of per-callee synthetic dispatch hub
	// functions inserted when an interface or abstract dispatch target fans out
	// across many callers and many targets. Routing S callers to 1 hub and 1 hub
	// to K targets keeps edge count O(S + K) instead of O(S * K) while preserving
	// exact reachability and evidence tiers (direct / dispatch / name_only).
	dispatchHubPrefix = "<dispatch>:"

	// dispatchHubType is the synthetic Type used by shared namespace-scoped
	// name_only hubs so ParseFunctionID and splitFunctionKey round-trip cleanly
	// even if a method name contains punctuation.
	dispatchHubType = "<dispatch>"

	// dispatchHubFanoutThreshold is the minimum number of expanded dispatch
	// aliases (per kind) before high-fan-out edges are routed through a hub
	// instead of duplicated on every call site. Small expansions stay direct so
	// low-fan-out call graphs remain unchanged.
	dispatchHubFanoutThreshold = 16
)

// IsSyntheticDispatchHub reports whether id names a synthetic dispatch hub
// created by buildCallerIndex to collapse O(callers * targets) fan-out.
func IsSyntheticDispatchHub(id FunctionID) bool {
	return id.Type == dispatchHubType || strings.HasPrefix(id.Name, dispatchHubPrefix)
}

// IsSyntheticDispatchHubKey reports whether a serialized FunctionID key names a
// synthetic dispatch hub.
func IsSyntheticDispatchHubKey(key string) bool {
	return strings.Contains(key, "("+dispatchHubType+").") ||
		strings.Contains(key, ")."+dispatchHubPrefix) ||
		strings.HasPrefix(key, dispatchHubPrefix)
}

// indexedMethod caches derived lookup attributes of one FunctionDecl so
// dispatch expansion does not re-allocate keys, normalized owners, or
// namespace roots inside inner loops.
type indexedMethod struct {
	decl    *FunctionDecl
	key     string
	owner   string
	nsRoot  string
	arity   int
	isClass bool
	isIface bool
}

// nameArityRootKey groups same-name, same-arity methods by namespace root for
// O(1) hub sizing and shared name_only hub materialization.
type nameArityRootKey struct {
	nsRoot      string
	methodArity string
}

// abstractDispatchResult splits an abstract-class dispatch expansion into its
// exact inherited targets, proven subtype overrides, and name_only heuristic
// targets (or a shared name_only hub descriptor when fan-out is large).
type abstractDispatchResult struct {
	inherited                []interfaceDispatchAlias
	overrides                []interfaceDispatchAlias
	heuristic                []interfaceDispatchAlias
	declaredType             string
	methodName               string
	arity                    int
	sharedNameOnlyHub        FunctionID
	sharedNameOnlyIncomplete bool
	sharedNameOnlyBaseRoot   string
	sharedNameOnlyKey        string
}

// interfaceDispatchResult splits an interface dispatch expansion into its
// typed interface_dispatch targets and its name_only targets (or a shared
// name_only hub descriptor when non-Go single-artifact fan-out is large).
type interfaceDispatchResult struct {
	direct            []interfaceDispatchAlias
	nameOnly          []interfaceDispatchAlias
	declaredType      string
	methodName        string
	arity             int
	sharedNameOnlyHub FunctionID
	sharedBaseRoot    string
	sharedParamKey    string
}

func indexMethodsByParamCount(graph *CallGraph) map[string][]indexedMethod {
	index := make(map[string][]indexedMethod)
	for key, fn := range graph.Functions {
		if fn == nil || IsSyntheticDispatchHub(fn.ID) {
			continue
		}
		k := methodParamCountKey(fn.ID.Name, len(fn.Parameters))
		index[k] = append(index[k], newIndexedMethod(key, fn))
	}
	return index
}

func methodParamCountKey(name string, params int) string {
	return methodLookupName(name) + "#" + strconv.Itoa(params)
}

func indexMethodsByOwnerAndArity(graph *CallGraph) map[string]map[string][]indexedMethod {
	index := make(map[string]map[string][]indexedMethod)
	for key, fn := range graph.Functions {
		if fn == nil || fn.ID.Type == "" || IsSyntheticDispatchHub(fn.ID) {
			continue
		}
		m := newIndexedMethod(key, fn)
		byArity := index[m.owner]
		if byArity == nil {
			byArity = make(map[string][]indexedMethod)
			index[m.owner] = byArity
		}
		ma := methodArityKey(fn.ID.Name)
		byArity[ma] = append(byArity[ma], m)
	}
	return index
}

func indexClassMethodsByRootArity(graph *CallGraph) map[nameArityRootKey][]indexedMethod {
	index := make(map[nameArityRootKey][]indexedMethod)
	for key, fn := range graph.Functions {
		if fn == nil || fn.OwnerType != ownerTypeClass || IsSyntheticDispatchHub(fn.ID) {
			continue
		}
		m := newIndexedMethod(key, fn)
		rk := nameArityRootKey{nsRoot: m.nsRoot, methodArity: methodArityKey(fn.ID.Name)}
		index[rk] = append(index[rk], m)
	}
	return index
}

func indexIncompleteMethodsByRootParamCount(byParamCount map[string][]indexedMethod, hierarchy *dispatchHierarchy) map[nameArityRootKey][]indexedMethod {
	index := make(map[nameArityRootKey][]indexedMethod)
	for paramKey, methods := range byParamCount {
		for _, m := range methods {
			if m.isIface {
				continue
			}
			if hierarchy != nil && hierarchy.hierarchyComplete(m.owner) {
				continue
			}
			rk := nameArityRootKey{nsRoot: m.nsRoot, methodArity: paramKey}
			index[rk] = append(index[rk], m)
		}
	}
	return index
}

func indexIncompleteClassMethodsByRootArity(byRootArity map[nameArityRootKey][]indexedMethod, hierarchy *dispatchHierarchy) map[nameArityRootKey][]indexedMethod {
	index := make(map[nameArityRootKey][]indexedMethod)
	for rk, methods := range byRootArity {
		for _, m := range methods {
			if hierarchy != nil && hierarchy.hierarchyComplete(m.owner) {
				continue
			}
			index[rk] = append(index[rk], m)
		}
	}
	return index
}

func newIndexedMethod(key string, fn *FunctionDecl) indexedMethod {
	return indexedMethod{
		decl:    fn,
		key:     key,
		owner:   declOwnerFQN(fn.ID),
		nsRoot:  namespaceRoot(fn.ID.Package),
		arity:   functionArity(fn.ID.Name),
		isClass: fn.OwnerType == ownerTypeClass,
		isIface: fn.OwnerType == ownerTypeInterface,
	}
}

// countNonStaticCallSites counts how many non-static call sites target each
// callee key across the graph, so buildCallerIndex knows whether a dispatch
// target is shared by multiple sites and benefits from hub routing.
func countNonStaticCallSites(graph *CallGraph, ecosystem string) map[string]int {
	counts := make(map[string]int)
	addCall := func(call *FunctionCall) {
		if call.StaticReceiver || (ecosystem == ecosystemPython && pythonBindsStatically(call)) {
			return
		}
		counts[call.Callee.String()]++
	}
	for _, fn := range graph.Functions {
		if fn == nil {
			continue
		}
		for i := range fn.Calls {
			addCall(&fn.Calls[i])
		}
		for i := range fn.ImplicitCalls {
			call := &fn.ImplicitCalls[i]
			if call.pythonImport || call.pythonClassValue || call.Reference {
				continue
			}
			addCall(call)
		}
	}
	return counts
}

func perCalleeDispatchHubID(callee FunctionID, kindTag string) FunctionID {
	typ := callee.Type
	if typ == "" {
		typ = dispatchHubType
	}
	return FunctionID{
		Package: callee.Package,
		Type:    typ,
		Name:    dispatchHubPrefix + kindTag + ":" + callee.Name,
	}
}

func sharedNameOnlyHubID(tag, nsRoot, methodKey string, incompleteOnly bool) FunctionID {
	scope := "all"
	if incompleteOnly {
		scope = "incomplete"
	}
	return FunctionID{
		Package: nsRoot,
		Type:    dispatchHubType,
		Name:    dispatchHubPrefix + "nameonly:" + tag + ":" + scope + ":" + methodKey,
	}
}

func (idx *dispatchIndexes) ensureSyntheticHub(hubID FunctionID) string {
	hubKey := hubID.String()
	if idx.syntheticHubs == nil {
		idx.syntheticHubs = make(map[string]*FunctionDecl)
	}
	if _, exists := idx.syntheticHubs[hubKey]; !exists {
		idx.syntheticHubs[hubKey] = &FunctionDecl{
			ID:        hubID,
			OwnerType: ownerTypeInterface,
			Abstract:  true,
		}
	}
	return hubKey
}

func (idx *dispatchIndexes) attachSyntheticHubs(graph *CallGraph) {
	for hubKey, decl := range idx.syntheticHubs {
		if _, exists := graph.Functions[hubKey]; !exists {
			graph.Functions[hubKey] = decl
		}
	}
}

func (idx *dispatchIndexes) emitHubAliasesOnce(
	graph *CallGraph,
	hubID FunctionID,
	aliases []interfaceDispatchAlias,
	kindOverride EdgeKind,
	declaredType string,
	methodName string,
	arity int,
) string {
	hubKey := idx.ensureSyntheticHub(hubID)
	if idx.emittedHubs == nil {
		idx.emittedHubs = make(map[string]bool)
	}
	if idx.emittedHubs[hubKey] {
		return hubKey
	}
	idx.emittedHubs[hubKey] = true
	for _, alias := range aliases {
		k := kindOverride
		if k == "" {
			k = alias.kind()
		}
		dt := alias.DeclaredType
		if dt == "" {
			dt = declaredType
		}
		idx.addCallerIndexed(graph.Callers, alias.CalleeKey, hubKey)
		recordEdgeResolutionWithMethod(graph, hubKey, alias.CalleeKey, k, dt, methodName, arity, 0, 0, 0)
	}
	return hubKey
}

func (idx *dispatchIndexes) emitSharedNameOnlyHubOnce(
	graph *CallGraph,
	hubID FunctionID,
	methods []indexedMethod,
	declaredType string,
	methodName string,
	arity int,
) string {
	hubKey := idx.ensureSyntheticHub(hubID)
	if idx.emittedHubs == nil {
		idx.emittedHubs = make(map[string]bool)
	}
	if idx.emittedHubs[hubKey] {
		return hubKey
	}
	idx.emittedHubs[hubKey] = true
	keys := make([]string, 0, len(methods))
	for _, m := range methods {
		keys = append(keys, m.key)
	}
	sort.Strings(keys)
	for _, calleeKey := range keys {
		idx.addCallerIndexed(graph.Callers, calleeKey, hubKey)
		recordEdgeResolutionWithMethod(graph, hubKey, calleeKey, EdgeKindNameOnly, declaredType, methodName, arity, 0, 0, 0)
	}
	return hubKey
}

// recordEdgeResolutionWithMethod records a hub->target edge resolution with an
// explicit grouping method name and arity so sibling dispatch targets share one
// dispatch group downstream without re-parsing calleeKey per edge.
func recordEdgeResolutionWithMethod(graph *CallGraph, callerKey, calleeKey string, kind EdgeKind, declaredType, method string, arity, callSite, startCol, endCol int) {
	if graph.EdgeResolutions == nil {
		graph.EdgeResolutions = make(map[string]EdgeResolution)
	}
	if method == "" {
		if calleeID, err := ParseFunctionID(calleeKey); err == nil {
			method = BaseFunctionName(calleeID.Name)
			arity = functionArity(calleeID.Name)
		}
	}
	resolution := EdgeResolution{
		Kind:         kind,
		DeclaredType: declaredType,
		MethodName:   method,
		Arity:        arity,
		CallSite:     callSite,
		StartCol:     startCol,
		EndCol:       endCol,
		callerKey:    callerKey,
		calleeKey:    calleeKey,
	}
	key := EdgeResolutionKey(callerKey, calleeKey, resolution)
	if existing, ok := graph.EdgeResolutions[key]; ok && edgeKindRank(existing.Kind) >= edgeKindRank(kind) {
		return
	}
	graph.EdgeResolutions[key] = resolution
}

// narrowAliasesByResolvedReceiver returns the subset of aliases whose declaring
// owner matches call.ResolvedReceiverType (by simple type name, matching
// graphfrag.disambiguateByReceiverType). Used when a call site with concrete
// receiver provenance targets a hub-routed dispatch surface.
func narrowAliasesByResolvedReceiver(aliases []interfaceDispatchAlias, resolvedReceiverType string) []interfaceDispatchAlias {
	want := simpleTypeName(resolvedReceiverType)
	if want == "" {
		return nil
	}
	var matched []interfaceDispatchAlias
	for _, a := range aliases {
		id, err := ParseFunctionID(a.CalleeKey)
		if err != nil {
			continue
		}
		if simpleTypeName(declOwnerFQN(id)) == want {
			matched = append(matched, a)
		}
	}
	return matched
}

// linkCallerToHub connects callerKey -> hubKey as an exact call edge at call's
// source site so the stitcher and tracer traverse from caller into the hub and
// then apply the hub's dispatch / name_only policy.
func (idx *dispatchIndexes) linkCallerToHub(graph *CallGraph, callerKey, hubKey string, call *FunctionCall) {
	idx.addCallerIndexed(graph.Callers, hubKey, callerKey)
	recordCallEdgeResolution(graph, callerKey, hubKey, EdgeKindExact, "", call)
}

// emitInterfaceDispatchResult wires an expanded interface dispatch result into
// graph, collapsing high-fan-out sets through synthetic hubs when multiple
// call sites share the same target (or a shared single-artifact name_only pool).
func (idx *dispatchIndexes) emitInterfaceDispatchResult(
	graph *CallGraph,
	callerKey string,
	targetKey string,
	call *FunctionCall,
	res interfaceDispatchResult,
) {
	sites := idx.nonStaticSites[targetKey]

	// 1. Typed interface_dispatch aliases.
	if len(res.direct) > 0 {
		useHub := sites > 1 && len(res.direct) > dispatchHubFanoutThreshold
		if useHub && call.ResolvedReceiverType != "" {
			if narrowed := narrowAliasesByResolvedReceiver(res.direct, call.ResolvedReceiverType); len(narrowed) == 1 {
				alias := narrowed[0]
				idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
				recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, alias.kind(), alias.DeclaredType, call)
				goto emitNameOnly
			}
		}
		if useHub {
			targetID, err := ParseFunctionID(targetKey)
			if err == nil {
				hubID := perCalleeDispatchHubID(targetID, "iface")
				hubKey := idx.emitHubAliasesOnce(graph, hubID, res.direct, "", res.declaredType, res.methodName, res.arity)
				idx.linkCallerToHub(graph, callerKey, hubKey, call)
			} else {
				for _, alias := range res.direct {
					idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
					recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, alias.kind(), alias.DeclaredType, call)
				}
			}
		} else {
			for _, alias := range res.direct {
				idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
				recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, alias.kind(), alias.DeclaredType, call)
			}
		}
	}

emitNameOnly:
	// 2. Shared single-artifact name_only hub (non-Go incomplete-hierarchy pool).
	if res.sharedNameOnlyHub.Name != "" {
		methods := idx.incompleteByRootParamCount[nameArityRootKey{nsRoot: res.sharedBaseRoot, methodArity: res.sharedParamKey}]
		hubKey := idx.emitSharedNameOnlyHubOnce(graph, res.sharedNameOnlyHub, methods, "", res.methodName, res.arity)
		idx.linkCallerToHub(graph, callerKey, hubKey, call)
		return
	}

	// 3. Per-interface name_only aliases (e.g. Go over-cap cross-package impls,
	// or multi-artifact incomplete-hierarchy candidates).
	if len(res.nameOnly) == 0 {
		return
	}
	if sites > 1 && len(res.nameOnly) > dispatchHubFanoutThreshold {
		if targetID, err := ParseFunctionID(targetKey); err == nil {
			hubID := perCalleeDispatchHubID(targetID, "no")
			hubKey := idx.emitHubAliasesOnce(graph, hubID, res.nameOnly, EdgeKindNameOnly, res.declaredType, res.methodName, res.arity)
			idx.linkCallerToHub(graph, callerKey, hubKey, call)
			return
		}
	}
	for _, alias := range res.nameOnly {
		idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
		recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, EdgeKindNameOnly, alias.DeclaredType, call)
	}
}

// emitAbstractDispatchResult wires an expanded abstract-class dispatch result
// into graph, keeping inherited exact edges direct and routing high-fan-out
// overrides / name_only heuristics through synthetic hubs.
func (idx *dispatchIndexes) emitAbstractDispatchResult(
	graph *CallGraph,
	callerKey string,
	callee FunctionID,
	calleeKey string,
	call *FunctionCall,
	res abstractDispatchResult,
) {
	// 1. Inherited exact methods (subject to overload selection).
	if len(res.inherited) > 0 {
		selected := selectInheritedOverloads(graph, call, graph.Functions[callerKey], res.inherited, idx.overloads)
		for _, alias := range selected {
			idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
			recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, alias.kind(), alias.DeclaredType, call)
		}
	}
	if call.StaticReceiver {
		return
	}

	sites := idx.nonStaticSites[calleeKey]

	// 2. Proven subtype overrides (EdgeKindInterfaceDispatch).
	if len(res.overrides) > 0 {
		useHub := sites > 1 && len(res.overrides) > dispatchHubFanoutThreshold
		if useHub && call.ResolvedReceiverType != "" {
			if narrowed := narrowAliasesByResolvedReceiver(res.overrides, call.ResolvedReceiverType); len(narrowed) == 1 {
				alias := narrowed[0]
				idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
				recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, alias.kind(), alias.DeclaredType, call)
				goto emitHeuristic
			}
		}
		if useHub {
			hubID := perCalleeDispatchHubID(callee, "abs")
			hubKey := idx.emitHubAliasesOnce(graph, hubID, res.overrides, EdgeKindInterfaceDispatch, res.declaredType, res.methodName, res.arity)
			idx.linkCallerToHub(graph, callerKey, hubKey, call)
		} else {
			for _, alias := range res.overrides {
				idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
				recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, alias.kind(), alias.DeclaredType, call)
			}
		}
	}

emitHeuristic:
	// 3. Shared single-artifact name_only hub.
	if res.sharedNameOnlyHub.Name != "" {
		rk := nameArityRootKey{nsRoot: res.sharedNameOnlyBaseRoot, methodArity: res.sharedNameOnlyKey}
		var methods []indexedMethod
		if res.sharedNameOnlyIncomplete {
			methods = idx.incompleteClassByRootArity[rk]
		} else {
			methods = idx.classByRootArity[rk]
		}
		hubKey := idx.emitSharedNameOnlyHubOnce(graph, res.sharedNameOnlyHub, methods, "", res.methodName, res.arity)
		idx.linkCallerToHub(graph, callerKey, hubKey, call)
		return
	}

	// 4. Per-callee name_only heuristics (small sets or multi-artifact).
	if len(res.heuristic) == 0 {
		return
	}
	if sites > 1 && len(res.heuristic) > dispatchHubFanoutThreshold {
		hubID := perCalleeDispatchHubID(callee, "absno")
		hubKey := idx.emitHubAliasesOnce(graph, hubID, res.heuristic, EdgeKindNameOnly, res.declaredType, res.methodName, res.arity)
		idx.linkCallerToHub(graph, callerKey, hubKey, call)
		return
	}
	for _, alias := range res.heuristic {
		idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
		recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, EdgeKindNameOnly, alias.DeclaredType, call)
	}
}
