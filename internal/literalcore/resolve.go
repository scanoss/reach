// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package literalcore

// Resolver returns the value a name holds, if known.
type Resolver func(name string) (any, bool)

// maxDepth bounds how many names deep Resolve follows a value, so a name
// that holds itself ends.
const maxDepth = 4

// Resolve replaces each Name in v that resolve knows with its value, nested
// names included; an unknown name becomes an Expr. A spread whose source
// resolves to a container of the same kind gives its entries in its place.
func Resolve(v any, resolve Resolver) any {
	return resolveValue(v, resolve, 0)
}

func resolveValue(v any, resolve Resolver, depth int) any {
	switch x := v.(type) {
	case Name:
		if depth >= maxDepth || resolve == nil {
			return Expr(x)
		}
		held, ok := resolve(string(x))
		if !ok {
			return Expr(x)
		}
		return resolveValue(held, resolve, depth+1)
	case List:
		return List(resolveEntries(x, resolve, depth, listEntries))
	case Map:
		return Map(resolveEntries(x, resolve, depth, mapEntries))
	case Call:
		x.Args = List(resolveEntries(x.Args, resolve, depth, listEntries))
		x.Kwargs = Map(resolveEntries(x.Kwargs, resolve, depth, mapEntries))
		return x
	default:
		return v
	}
}

// resolveEntries resolves each entry's value; unpack gives the entries of a
// spread's source when it is a container of the kind being built.
func resolveEntries(entries []Entry, resolve Resolver, depth int, unpack func(any) ([]Entry, bool)) []Entry {
	out := make([]Entry, 0, len(entries))
	for _, e := range entries {
		e.Value = resolveValue(e.Value, resolve, depth)
		if !e.Spread {
			out = append(out, e)
			continue
		}
		if inner, ok := unpack(e.Value); ok {
			out = append(out, inner...)
			continue
		}
		e.Value = Expr(Text(e.Value))
		out = append(out, e)
	}
	return out
}

func listEntries(v any) ([]Entry, bool) {
	l, ok := v.(List)
	return l, ok && l != nil
}

func mapEntries(v any) ([]Entry, bool) {
	m, ok := v.(Map)
	return m, ok && m != nil
}
