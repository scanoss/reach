// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"sort"
	"strings"
	"sync"

	"github.com/scanoss/reach/callgraph/contracts"
)

// callbackCandidate is one argument of a call that names a function: its
// position (-1 for a keyword argument), keyword, text and target.
type callbackCandidate struct {
	position int
	keyword  string
	arg      string
	target   FunctionID
}

// contractCallbackNamesCache maps a knowledge base to the method names its
// contracts declare a callback parameter on.
var contractCallbackNamesCache sync.Map // *contracts.KnowledgeBase -> map[string]bool

// contractCallbackNames are the method names (the last segment of a contract
// method) the installed ecosystem KB declares a callback parameter on: the
// parser keeps candidate targets only for calls of these names.
func contractCallbackNames(ecosystem string) map[string]bool {
	kb, err := contracts.ForEcosystem(ecosystem)
	if err != nil || kb == nil {
		return nil
	}
	if names, ok := contractCallbackNamesCache.Load(kb); ok {
		return names.(map[string]bool)
	}
	names := map[string]bool{}
	for _, ctrs := range kb.Contracts {
		for i := range ctrs {
			if len(ctrs[i].ParametersWithRole(contracts.ParameterCallback)) > 0 {
				names[ctrs[i].Method[strings.LastIndexByte(ctrs[i].Method, '.')+1:]] = true
			}
		}
	}
	contractCallbackNamesCache.Store(kb, names)
	return names
}

// pythonCallbackCandidates are the arguments of call that name a function.
func pythonCallbackCandidates(call *FunctionCall, decl *FunctionDecl, analysis *FileAnalysis, bound map[string]bool) []callbackCandidate {
	var out []callbackCandidate
	for i, arg := range call.Arguments {
		arg = strings.TrimSpace(arg)
		c := callbackCandidate{position: i, arg: arg}
		if m := callbackKeyword.FindStringSubmatch(arg); m != nil {
			c.position, c.keyword, c.arg = -1, m[1], strings.TrimSpace(m[2])
		}
		if target, ok := pythonCallbackTarget(c.arg, decl, analysis, bound); ok {
			c.target = target
			out = append(out, c)
		}
	}
	return out
}

// linkPythonContractCallbacks adds, once calls are typed, a reference edge
// from each call whose contract declares a callback parameter to the
// function passed there.
func (b *Builder) linkPythonContractCallbacks(graph *CallGraph, kb *contracts.KnowledgeBase) {
	if kb == nil || len(kb.Contracts) == 0 {
		return
	}
	var idx *dispatchIndexes
	touched := map[string]bool{}
	for callerKey, fn := range graph.Functions {
		for i := range fn.Calls {
			call := &fn.Calls[i]
			if len(call.callbackCandidates) == 0 {
				continue
			}
			params := contractCallbackParameters(kb.ContractsForTolerant(pythonCallFQN(call), len(call.Arguments)))
			for _, c := range call.callbackCandidates {
				if !callbackParameter(params, c) {
					continue
				}
				ref := callbackReference(call, c.target, c.arg)
				before := len(fn.ImplicitCalls)
				fn.ImplicitCalls = appendCallbackReference(fn.ImplicitCalls, ref)
				if len(fn.ImplicitCalls) == before {
					continue
				}
				if idx == nil {
					seeded := newSeededDispatchIndexes(graph, b.ecosystem)
					idx = &seeded
				}
				b.indexCallbackReference(graph, callerKey, &fn.ImplicitCalls[len(fn.ImplicitCalls)-1], *idx)
				touched[callerKey] = true
			}
			call.callbackCandidates = nil
		}
	}
	if len(touched) > 0 {
		for _, callers := range graph.Callers {
			sort.Strings(callers)
		}
	}
}

// contractCallbackParameters are the callback parameters of the first
// contract that declares any.
func contractCallbackParameters(ctrs []contracts.Contract) []contracts.ParameterContract {
	for i := range ctrs {
		if params := ctrs[i].ParametersWithRole(contracts.ParameterCallback); len(params) > 0 {
			return params
		}
	}
	return nil
}

func callbackParameter(params []contracts.ParameterContract, c callbackCandidate) bool {
	for _, p := range params {
		if c.position >= 0 && p.Index != nil && *p.Index == c.position || c.keyword != "" && p.Name == c.keyword {
			return true
		}
	}
	return false
}
