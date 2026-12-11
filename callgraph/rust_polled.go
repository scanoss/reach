// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// rust_polled.go gives a hand-written future's poll a caller. A Rust future
// runs when an executor polls it: hyper's client builds `ResponseFuture {
// inner }` and hands it back, its handshake builds `Connection { inner:
// Some(ProtoClient::H1 { h1: Dispatcher::new(..) }) }` and spawns it, and
// reqwest's execute_request builds `Pending { inner: PendingInner::Request(..)
// }`. No code of the crate calls `<ResponseFuture as Future>::poll`: tokio,
// `.await` or a generic `fut.poll(cx)` does, so every response body hyper
// decodes read unreachable from a client that sends a request.
//
// A function that builds a value of a type the crate implements Future for
// references that type's poll, and one the crate implements Stream for its
// poll_next, as a rapid type analysis takes a constructed type's virtual
// methods as reachable. Building a value is taken as running it: a future
// built and never polled is an over-approximation, never a false
// unreachable. An enum variant (`ProtoClient::H1 { .. }`) builds its enum.

// rustNodeStructExpression is a struct literal, `T { field: value }`.
const rustNodeStructExpression = "struct_expression"

// rustPolledTraits maps a trait a runtime drives a value through to the
// method it calls.
var rustPolledTraits = map[string]string{
	"Future": "poll",
	"Stream": "poll_next",
}

// recordPolledType records the type an `impl Future for T` or `impl Stream for
// T` block implements, by its bare name.
func (f *rustFileFacts) recordPolledType(node *sitter.Node, src []byte, typeName string) {
	trait := node.ChildByFieldName("trait")
	if trait == nil || typeName == "" {
		return
	}
	text := stripRustGenericArgs(trait.Content(src))
	if i := strings.LastIndex(text, "::"); i >= 0 {
		text = text[i+2:]
	}
	if method, ok := rustPolledTraits[strings.TrimSpace(text)]; ok {
		f.polled[typeName] = method
	}
}

// polledMethod returns the method the runtime polls a type of this bare name
// through, from this file or the crate.
func (f *rustFileFacts) polledMethod(name string) (string, bool) {
	for ; f != nil; f = f.fallback {
		if method, ok := f.polled[name]; ok {
			return method, true
		}
	}
	return "", false
}

// rustPolledConstruction returns the reference a struct literal makes to the
// poll of the future it builds, or nil when it builds no type the crate polls.
func (p *RustParser) rustPolledConstruction(node *sitter.Node, ctx *rustTypeCtx, filePath string) *FunctionCall {
	name := nodeFieldText(node, "name", ctx.src)
	if name == "" || ctx.analysis == nil {
		return nil
	}
	path := stripRustGenericArgs(name)
	segments := strings.Split(path, "::")
	// The struct itself, then the enum of a variant.
	for i := len(segments) - 1; i >= 0 && i >= len(segments)-2; i-- {
		method, ok := ctx.analysis.rustFacts.polledMethod(segments[i])
		if !ok {
			continue
		}
		typeText := strings.Join(segments[:i+1], "::")
		if typeText == rustSelfType {
			typeText = ctx.selfType
		}
		pkg, typ := rustQualifyType(ctx.analysis, ctx.analysis.rustFacts, typeText)
		if pkg == "" || typ == "" {
			return nil
		}
		return &FunctionCall{
			Callee:    FunctionID{Package: pkg, Type: typ, Name: method},
			Raw:       name,
			FilePath:  filePath,
			Line:      int(node.StartPoint().Row) + 1,
			StartCol:  int(node.StartPoint().Column) + 1,
			EndCol:    int(node.EndPoint().Column) + 1,
			EndLine:   int(node.EndPoint().Row) + 1,
			Reference: rustCrateRoot(pkg) == rustCrateRoot(ctx.analysis.PackagePath),
		}
	}
	return nil
}
