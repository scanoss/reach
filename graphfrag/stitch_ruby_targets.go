// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

import "strings"

// rubyPublicTargets resolves a Ruby external call against the closure's
// RubyExports when the raw target key did not match directly.
//
// Three Ruby shapes miss a raw lookup:
//  1. A caller outside the root directory (`lib/webframe.rb`, `app/controllers/c.rb`)
//     prefixes the target with its own directory package (`webframe::lib.(Codec::Parser).parse#1`),
//     whereas RubyExports keys every method by constant path alone (`(Codec::Parser).parse`).
//  2. A local variable typed by a constructor (`r = Router.new; r.handle(x)`) keeps its
//     class in ResolvedReceiverType rather than Callee.Type so class-receiver rules do not
//     false-match instance calls, leaving target as `pkg.handle#1`.
//  3. Instantiating a dependency class (`Codec::Parser.new(..)`) calls `.new`, which runs
//     `initialize` when the class defines no custom `self.new`.
func rubyPublicTargets(
	e callEdge,
	self ComponentKey,
	directDeps map[ComponentKey]bool,
	functionsBySignature map[string][]graphNode,
	public pythonPublicNames,
	hierarchy *typeHierarchy,
) []graphNode {
	pub := rubyPublicKey(e.target, e.resolvedReceiverType)
	if pub == "" {
		return nil
	}
	if nodes := public.targets(pub, self, directDeps, functionsBySignature, hierarchy); len(nodes) > 0 {
		return nodes
	}
	if strings.HasSuffix(pub, ").new") {
		initPub := strings.TrimSuffix(pub, "new") + "initialize"
		return public.targets(initPub, self, directDeps, functionsBySignature, hierarchy)
	}
	return nil
}

// rubyPublicKey returns the `(Const::Path).method` public path for a Ruby call
// target, or "" when the call carries no constant owner.
func rubyPublicKey(target, resolvedReceiverType string) string {
	trimmed := trimArity(target)
	if idx := strings.Index(trimmed, ".("); idx >= 0 {
		return trimmed[idx+1:]
	}
	if strings.HasPrefix(trimmed, "(") {
		return trimmed
	}
	if resolvedReceiverType == "" {
		return ""
	}
	method := trimmed
	if dot := strings.LastIndex(method, "."); dot >= 0 {
		method = method[dot+1:]
	}
	if method == "" {
		return ""
	}
	return "(" + resolvedReceiverType + ")." + method
}
