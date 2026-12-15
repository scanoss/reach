// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"strings"

	"github.com/scanoss/reach/literal"
)

// The shared matcher calls the hooks below with no condition: each is a
// no-op on a card that reads no values (a nil valueSpec).

// valueUse is what a finding keeps until its card's values are read: the
// spec, the metadata template they fill, the text of every variable the card
// bound and, for a DSL card, the card and the call.
type valueUse struct {
	spec     *valueSpec
	template *OMap
	texts    map[string]string
	card     *Card
	site     *Site
}

// seenKey is a finding's key among those of one fragment. Each card of a
// rule that reads values reports what it read, so its key is its own.
func (s *valueSpec) seenKey(key string, owner any) string {
	if s == nil {
		return key
	}
	return fmt.Sprintf("%s\x00%p", key, owner)
}

// cardUse is the valueUse of DSL card c matched at site with env.
func (s *valueSpec) cardUse(c *Card, site *Site, env Env) *valueUse {
	if s == nil {
		return nil
	}
	return &valueUse{spec: s, template: c.Metadata, texts: capturedValues(env), card: c, site: site}
}

// entryUse is the valueUse of index entry e (a site or formula card) matched
// at site with the regex groups it captured.
func (s *valueSpec) entryUse(e *Entry, site *Site, groups fillGroups) *valueUse {
	if s == nil {
		return nil
	}
	return &valueUse{spec: s, template: e.Metadata.M, texts: entryTexts(e, site, groups), site: site}
}

// entryTexts is the text of every variable entry e bound at site: its regex
// groups and its metavariables' arguments as written.
func entryTexts(e *Entry, site *Site, groups fillGroups) map[string]string {
	out := make(map[string]string, len(groups)+len(e.Args))
	for i := range e.Args {
		arg := &e.Args[i]
		if arg.Name == nil || arg.Kind != strMetavar {
			continue
		}
		if text := argText(arg.param(site.Params)); text != nil {
			out[strings.TrimPrefix(*arg.Name, "$")] = *text
		}
	}
	for name, text := range groups {
		if text != nil {
			out[strings.TrimPrefix(name, "$")] = *text
		}
	}
	return out
}

// variablesAt are the variables use bound at the call finding f reports,
// read in lang from the literals its fragment carries.
func (u *valueUse) variablesAt(f *Finding, literals *fragmentLiterals, lang string) *callValues {
	call := &callValues{
		names: literals.names(lang, fileLine{f.File, f.Line}, u.site),
		texts: u.texts, groups: u.spec.groups, read: map[string]cell{},
	}
	call.readUnpacked(u.card, u.site)
	return call
}

// valueLanguages names the reader of the literals in an ecosystem's
// fragments. An ecosystem with none reads only the scalars every language shares.
var valueLanguages = map[string]string{
	ecosystemPython: literal.Python,
	ecosystemNode:   literal.JavaScript,
}

// expandValues replaces each finding of a card that reads values by the
// findings of its rows, their metadata filled from the values. Two that
// report the same entry with the same metadata are one.
func expandValues(found []*Finding, frag *FragmentJSON, fr *Frag) []*Finding {
	if !readsValues(found) {
		return found
	}
	lang := valueLanguages[frag.ScanMetadata.Ecosystem]
	literals := newFragmentLiterals(frag, fr, callsRead(found))
	out := make([]*Finding, 0, len(found))
	seen := map[string]bool{}
	for _, f := range found {
		if f.values == nil {
			out = append(out, f)
			continue
		}
		for _, expanded := range f.values.expand(f, literals, lang) {
			if key := repeatKey(expanded); !seen[key] {
				seen[key] = true
				out = append(out, expanded)
			}
		}
	}
	return out
}

// callsRead says which calls the findings read values at: the ones they
// report and the other calls of the same functions.
func callsRead(found []*Finding) func(function *FunctionJSON, line int) bool {
	lines, functions := map[fileLine]bool{}, map[string]bool{}
	for _, f := range found {
		if f.values == nil {
			continue
		}
		lines[fileLine{f.File, f.Line}] = true
		if f.values.site != nil {
			functions[f.values.site.Caller] = true
		}
	}
	return func(function *FunctionJSON, line int) bool {
		return functions[function.Key] || lines[fileLine{function.FilePath, line}]
	}
}

func readsValues(found []*Finding) bool {
	for _, f := range found {
		if f.values != nil {
			return true
		}
	}
	return false
}

// expand is the findings of f once its card's values are read: one per row.
func (u *valueUse) expand(f *Finding, literals *fragmentLiterals, lang string) []*Finding {
	rows := u.spec.rows(u.variablesAt(f, literals, lang))
	out := make([]*Finding, 0, len(rows))
	for _, row := range rows {
		expanded := *f
		expanded.values = nil
		expanded.Metadata = u.spec.fill(u.template, f.Metadata, row.vars, u.texts)
		row.report(&expanded)
		out = append(out, &expanded)
	}
	return out
}

// ReadsValueBindings reports whether a card reads values as data: only then
// is a graph built with callgraph.WithValueBindings of use.
func (a *Assets) ReadsValueBindings() bool {
	if a.index != nil {
		for _, e := range a.index.Entries {
			if e.vals != nil {
				return true
			}
		}
	}
	if a.cards == nil {
		return false
	}
	for _, c := range a.cards.Cards {
		if c.vals != nil {
			return true
		}
	}
	for _, e := range a.cards.Formula {
		if e.vals != nil {
			return true
		}
	}
	return false
}
