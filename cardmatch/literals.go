// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"

	"github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/literal"
)

// moduleKeySuffix ends the key of a module's top-level code.
const moduleKeySuffix = ".<module>"

// attachLiterals sets each finding's Literals: the values its card bound
// that read, in lang, as a list or map literal, with the names in them
// resolved to the literal they were last assigned (frag.ValueBindings).
func attachLiterals(found []*Finding, frag *FragmentJSON, lang string) {
	for _, f := range found {
		for name, text := range f.bound {
			if name == "" || name[0] >= '0' && name[0] <= '9' {
				continue // a positional regex group, not a bound variable
			}
			v, ok := literal.Parse(lang, text)
			if !ok {
				continue
			}
			v = literal.Resolve(v, bindingResolver(frag.ValueBindings[f.File], lang, f.Caller, f.Line))
			if !literal.IsContainer(v) {
				continue
			}
			if f.Literals == nil {
				f.Literals = map[string]any{}
			}
			f.Literals[name] = v
		}
	}
}

// bindingResolver resolves a name used at line of function caller: the last
// assignment before line in that function, else the module's last top-level
// assignment (before line when the use is itself at top level).
func bindingResolver(bindings []graphfrag.GraphFragmentValueBinding, lang, caller string, line int) literal.Resolver {
	if len(bindings) == 0 {
		return nil
	}
	atTop := strings.HasSuffix(caller, moduleKeySuffix)
	return func(name string) (any, bool) {
		var local, top *graphfrag.GraphFragmentValueBinding
		for i := range bindings {
			b := &bindings[i]
			if b.Name != name {
				continue
			}
			switch {
			case b.CallerKey == caller && b.Line <= line:
				if local == nil || b.Line >= local.Line {
					local = b
				}
			case strings.HasSuffix(b.CallerKey, moduleKeySuffix) && !atTop:
				if top == nil || b.Line >= top.Line {
					top = b
				}
			}
		}
		if local == nil {
			local = top
		}
		if local == nil {
			return nil, false
		}
		return literal.Parse(lang, local.Text)
	}
}
