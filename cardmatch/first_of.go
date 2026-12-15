// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

// first_of (v4 card files): a match or site card holds ordered alternatives,
// each the part of the card that varies, and at a call only the lowest-index
// alternative that matches reports.

import (
	"fmt"
)

const keyFirstOf = "first_of"

var (
	// An alternative never picks the call: the shared body does, so every
	// alternative of a card is tried in the same bucket, in its order.
	matchTargetKeys = setOf("call", "new", "super", "method", "method_regex", strType, strAny)
	siteTargetKeys  = setOf("receiver", strType, "method", "method_regex", "callee")
)

// altGroup is the identity of one first_of card.
type altGroup struct{}

// altTag places a loaded card or entry in its first_of card.
type altTag struct {
	group *altGroup
	idx   int
}

// winAt records that alternative t matched at the current call; won is the
// lowest matching index of each group there.
func winAt(won map[*altGroup]int, t *altTag) map[*altGroup]int {
	if won == nil {
		won = map[*altGroup]int{}
	}
	if w, ok := won[t.group]; !ok || t.idx < w {
		won[t.group] = t.idx
	}
	return won
}

// lost: an earlier alternative of t's card already matched at this call.
func lost(won map[*altGroup]int, t *altTag) bool {
	w, ok := won[t.group]
	return ok && w < t.idx
}

// expandFirstOf is card c of file path as one card per alternative, in their
// order: c without first_of, with the alternative's rule and its body merged
// into the card's match or site mapping.
func expandFirstOf(c *OMap, path string) ([]*OMap, error) {
	rule := asOr[string](c.GetOr("rule"))
	kind, targets := "match", matchTargetKeys
	if c.Has("site") {
		kind, targets = "site", siteTargetKeys
	}
	shared, ok := c.GetOr(kind).(*OMap)
	if !ok || c.Has(keyFlow) || (kind == "match" && c.Has("site")) {
		return nil, fmt.Errorf("%s: card %s: first_of applies to a match or site card", path, rule)
	}
	alts, ok := c.GetOr(keyFirstOf).([]any)
	if !ok || len(alts) == 0 {
		return nil, fmt.Errorf("%s: card %s: first_of is not a non-empty list", path, rule)
	}
	var out []*OMap
	bodies := make([]string, 0, len(alts))
	for i, aAny := range alts {
		a, ok := aAny.(*OMap)
		if !ok {
			return nil, fmt.Errorf("%s: card %s: first_of alternative %d is not a mapping", path, rule, i)
		}
		altRule := rule
		if r, has := a.Get("rule"); has {
			if altRule, ok = r.(string); !ok {
				return nil, fmt.Errorf("%s: card %s: first_of alternative %d: rule is not a string", path, rule, i)
			}
		}
		body, own := &OMap{}, &OMap{}
		for j, k := range a.Keys {
			ks, _ := k.(string)
			switch {
			case ks == "rule" || ks == "note":
				continue
			case ks == keyLet || ks == keyEach:
				own.Set(k, a.Vals[j]) // the alternative's own, in place of the card's
				continue
			case targets[ks]:
				return nil, fmt.Errorf("%s: card %s: first_of alternative %d: %s picks the call; it belongs in the card's %s", path, rule, i, ks, kind)
			case shared.Has(ks):
				return nil, fmt.Errorf("%s: card %s: first_of alternative %d: %s is already in the card's %s", path, rule, i, ks, kind)
			}
			body.Set(k, a.Vals[j])
		}
		if body.Len() == 0 && i < len(alts)-1 {
			return nil, fmt.Errorf("%s: card %s: first_of alternative %d has no condition and is not last: the alternatives after it never report", path, rule, i)
		}
		repr := pyRepr(body)
		for j, prev := range bodies {
			if prev == repr {
				return nil, fmt.Errorf("%s: card %s: first_of alternative %d repeats alternative %d: it never reports", path, rule, i, j)
			}
		}
		bodies = append(bodies, repr)
		merged := &OMap{}
		for j, k := range shared.Keys {
			merged.Set(k, shared.Vals[j])
		}
		for j, k := range body.Keys {
			merged.Set(k, body.Vals[j])
		}
		card := &OMap{}
		for j, k := range c.Keys {
			switch k {
			case keyFirstOf:
			case keyLet, keyEach:
				if !own.Has(pyStr(k)) {
					card.Set(k, c.Vals[j])
				}
			case "rule":
				card.Set(k, altRule)
			case kind:
				card.Set(k, merged)
			default:
				card.Set(k, c.Vals[j])
			}
		}
		for j, k := range own.Keys {
			card.Set(k, own.Vals[j])
		}
		out = append(out, card)
	}
	return out, nil
}

// cardRules are the rules card c reports: its own and, on a v4 card with
// first_of, those its alternatives name.
func cardRules(c *OMap, v4 bool) []string {
	rule := asOr[string](c.GetOr("rule"))
	out := []string{rule}
	if !v4 {
		return out
	}
	alts, _ := c.GetOr(keyFirstOf).([]any)
	for _, aAny := range alts {
		if a, ok := aAny.(*OMap); ok {
			if r, ok := a.GetOr("rule").(string); ok && r != rule {
				out = append(out, r)
			}
		}
	}
	return out
}
