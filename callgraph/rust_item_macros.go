// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"context"
	"os"

	sitter "github.com/smacker/go-tree-sitter"
)

// rust_item_macros.go reads the items a crate writes inside an item-level
// macro: hyper 0.14 declares its client behind its own `cfg_feature!`
//
//	cfg_feature! {
//	    #![feature = "client"]
//	    pub mod client;
//	    pub use crate::client::Client;
//	}
//
// and tokio its runtime behind `cfg_rt!`. tree-sitter reads such a body as a
// token tree, so the parser saw none of its items: no function, impl, `use`
// or re-export, and `reqwest`'s `hyper::Client` joined nothing. The source is
// rewritten in place before it is parsed: the macro's name, `!`, its braces,
// and the inner attributes that open its body become spaces, so every byte,
// line and column of the items keeps its place. Only a braced body that
// parses as items on its own is unwrapped; `macro_rules!` definitions,
// `lazy_static!`, `bitflags!` and other bodies of their own syntax stay
// token trees. The features the macro gates are not evaluated: every item is
// read, as a `#[cfg(feature = ..)]` item already is.

// rustItemMacroPasses bounds the unwrapping of macros nested in an
// unwrapped body.
const rustItemMacroPasses = 4

// rustReadSource reads a Rust file with its item-level macros unwrapped.
func rustReadSource(parser *sitter.Parser, path string) ([]byte, error) {
	src, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return rustUnwrapItemMacros(parser, src), nil
}

// rustUnwrapItemMacros returns src with every item-level macro whose braced
// body parses as items replaced by its body, in place. src itself is not
// modified.
func rustUnwrapItemMacros(parser *sitter.Parser, src []byte) []byte {
	out := src
	for pass := 0; pass < rustItemMacroPasses; pass++ {
		tree, err := parser.ParseCtx(context.TODO(), nil, out)
		if err != nil {
			return out
		}
		var spans [][2]uint32
		rustCollectItemMacros(tree.RootNode(), out, &spans)
		tree.Close()
		next, changed := out, false
		for _, span := range spans {
			body, ok := rustItemMacroBody(parser, out, span)
			if !ok {
				continue
			}
			if !changed {
				next = append([]byte(nil), out...)
				changed = true
			}
			copy(next[span[0]:span[1]], body)
		}
		if !changed {
			return out
		}
		out = next
	}
	return out
}

// rustCollectItemMacros appends the spans of the macro invocations that stand
// as items: directly in a file, a module, an impl or a trait.
func rustCollectItemMacros(n *sitter.Node, src []byte, spans *[][2]uint32) {
	for i := 0; i < int(n.NamedChildCount()); i++ {
		child := n.NamedChild(i)
		switch child.Type() {
		case "macro_invocation":
			if name := child.ChildByFieldName("macro"); name != nil && name.Content(src) != "macro_rules" {
				*spans = append(*spans, [2]uint32{child.StartByte(), child.EndByte()})
			}
		case "mod_item", "impl_item", "trait_item":
			if body := child.ChildByFieldName("body"); body != nil {
				rustCollectItemMacros(body, src, spans)
			}
		}
	}
}

// rustItemMacroBody returns the replacement for the macro invocation at span:
// its text with everything but the body's items blanked, when its body is
// braced and parses as items.
func rustItemMacroBody(parser *sitter.Parser, src []byte, span [2]uint32) ([]byte, bool) {
	text := src[span[0]:span[1]]
	open := -1
	for i, b := range text {
		if b == '{' {
			open = i
			break
		}
		if b == '(' || b == '[' {
			return nil, false
		}
	}
	end := len(text) - 1
	if open < 0 || text[end] != '}' {
		return nil, false
	}
	out := append([]byte(nil), text...)
	blankRust(out[:open+1])
	blankRust(out[end:])
	rustBlankInnerAttributes(out[open+1 : end])
	tree, err := parser.ParseCtx(context.TODO(), nil, out)
	if err != nil {
		return nil, false
	}
	defer tree.Close()
	root := tree.RootNode()
	if root.HasError() || root.NamedChildCount() == 0 {
		return nil, false
	}
	return out, true
}

// rustBlankInnerAttributes blanks the inner attributes (`#![feature =
// "client"]`) that open a macro body: in a body read as items they would
// stand after other items.
func rustBlankInnerAttributes(body []byte) {
	i := 0
	for {
		for i < len(body) && (body[i] == ' ' || body[i] == '\t' || body[i] == '\n' || body[i] == '\r') {
			i++
		}
		if i+2 >= len(body) || body[i] != '#' || body[i+1] != '!' || body[i+2] != '[' {
			return
		}
		depth, j := 0, i+2
		for ; j < len(body); j++ {
			if body[j] == '[' {
				depth++
			} else if body[j] == ']' {
				depth--
				if depth == 0 {
					break
				}
			}
		}
		if j >= len(body) {
			return
		}
		blankRust(body[i : j+1])
		i = j + 1
	}
}

// blankRust turns every byte of b but line breaks into a space.
func blankRust(b []byte) {
	for i := range b {
		if b[i] != '\n' && b[i] != '\r' {
			b[i] = ' '
		}
	}
}
