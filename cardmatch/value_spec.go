// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"maps"
	"regexp"
	"strings"
)

// keyExtract names parts of the values a card bound, by path, as variables
// its rule's metadata takes typed.
const keyExtract = "extract"

var (
	variableRx   = regexp.MustCompile(`^[A-Za-z_]\w*$`)
	regexGroupRx = regexp.MustCompile(`\(\?P?<([A-Za-z_]\w*)>`)
	metavarRx    = regexp.MustCompile(`\$([A-Za-z_]\w*)`)
	// notPatternKeys are the card keys that bind no variable.
	notPatternKeys = setOf(keyExtract, keyForEach, "rule", "note", "metadata", "lossy")
)

// extraction is one entry of extract: the variable takes the first of its
// paths that exists.
type extraction struct {
	name  string
	paths []valuePath
}

// valueSpec is what a card reads as data. A card without the keys has none,
// and is matched and filled as any other.
type valueSpec struct {
	forEach *forEach // nil without for_each
	extract []extraction
	// names are the variables the spec defines.
	names map[string]bool
	// groups are the card's named regex groups: their values are strings as captured.
	groups map[string]bool
}

// loadValueSpec reads the value keys of a card; nil when it has none.
func loadValueSpec(card *OMap) (*valueSpec, error) {
	if !card.Has(keyExtract) && !card.Has(keyForEach) {
		return nil, nil
	}
	spec := &valueSpec{names: map[string]bool{}, groups: map[string]bool{}}
	if err := spec.loadForEach(card); err != nil {
		return nil, err
	}
	if err := spec.loadExtract(card); err != nil {
		return nil, err
	}
	if err := spec.checkNames(card); err != nil {
		return nil, err
	}
	return spec, nil
}

func (s *valueSpec) loadForEach(card *OMap) error {
	v, has := card.Get(keyForEach)
	if !has {
		return nil
	}
	f, err := parseForEach(v)
	if err != nil {
		return err
	}
	s.forEach = f
	for _, name := range []string{f.key, f.value} {
		if name != "" {
			s.names[name] = true
		}
	}
	return nil
}

func (s *valueSpec) loadExtract(card *OMap) error {
	v, has := card.Get(keyExtract)
	if !has {
		return nil
	}
	entries, ok := v.(*OMap)
	if !ok {
		return fmt.Errorf("%s is not a mapping", keyExtract)
	}
	for i, k := range entries.Keys {
		name, _ := k.(string)
		if !variableRx.MatchString(name) {
			return fmt.Errorf("%s %s is not a variable name", keyExtract, pyRepr(k))
		}
		paths, err := parsePaths(entries.Vals[i])
		if err != nil {
			return fmt.Errorf("%s %s: %w", keyExtract, name, err)
		}
		s.extract = append(s.extract, extraction{name: name, paths: paths})
		s.names[name] = true
	}
	return nil
}

// checkNames rejects a variable the card's patterns already bind: metadata
// that reads it would change meaning.
func (s *valueSpec) checkNames(card *OMap) error {
	bound := map[string]bool{}
	for i, k := range card.Keys {
		if key, _ := k.(string); !notPatternKeys[key] {
			collectCardNames(card.Vals[i], bound, s.groups)
		}
	}
	for _, name := range sortedKeys(s.names) {
		if bound[name] || s.groups[name] {
			return fmt.Errorf("%s names a variable the card already binds: $%s would change meaning", name, name)
		}
	}
	return nil
}

// collectCardNames adds the variables the patterns under v bind (bind, var,
// bind_method, the metavariables of a pattern) to bound and the named
// groups of their regexes to groups. A site's callee binds no variable.
func collectCardNames(v any, bound, groups map[string]bool) {
	switch x := v.(type) {
	case *OMap:
		for i, k := range x.Keys {
			key, _ := k.(string)
			if key == "callee" {
				continue
			}
			if name, isText := x.Vals[i].(string); isText && (key == "bind" || key == "var" || key == "bind_method") {
				bound[strings.TrimLeft(name, "$")] = true
			}
			collectCardNames(x.Vals[i], bound, groups)
		}
	case []any:
		for _, item := range x {
			collectCardNames(item, bound, groups)
		}
	case string:
		for _, m := range regexGroupRx.FindAllStringSubmatch(x, -1) {
			groups[m[1]] = true
		}
		for _, m := range metavarRx.FindAllStringSubmatch(x, -1) {
			bound[m[1]] = true
		}
	}
}

// layer is a set of variables over the ones below it.
type layer struct {
	cells map[string]cell
	below variables
}

func (l layer) lookup(name string) (cell, bool) {
	if c, ok := l.cells[name]; ok {
		return c, true
	}
	return l.below.lookup(name)
}

// evaluate is the variables of one finding: local, then each extraction in
// order, over the ones bound at the call. An extraction reads the ones
// before it, and one with no value leaves its variable unset.
func (s *valueSpec) evaluate(local map[string]cell, call variables) layer {
	out := layer{cells: maps.Clone(local), below: call}
	if out.cells == nil {
		out.cells = map[string]cell{}
	}
	for _, e := range s.extract {
		c, ok := firstPath(e.paths, out)
		if !ok {
			delete(out.cells, e.name) // no path exists: the variable has no value
			continue
		}
		out.cells[e.name] = c // a literal, or the text of what the path holds
	}
	return out
}
