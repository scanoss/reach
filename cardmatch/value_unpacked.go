// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"strings"

	"github.com/scanoss/reach/literal"
)

// readUnpacked reads the keyword arguments card binds that the call does not
// write itself but unpacks from a literal (`f(**OPTIONS)`).
func (v *callValues) readUnpacked(card *Card, site *Site) {
	if card == nil || card.Match == nil || site == nil {
		return
	}
	args, _ := card.Match.GetOr("args").(*OMap)
	unpacked := v.unpackedLiterals(site)
	if args == nil || len(unpacked) == 0 {
		return
	}
	for i, k := range args.Keys {
		keyword, name := boundKeyword(k, args.Vals[i])
		if _, written := v.texts[name]; written || name == "" {
			continue
		}
		for _, source := range unpacked {
			if value, how := literal.Lookup(source.value, keyword); how != literal.Missing {
				v.read[name] = cellOf(value)
			}
		}
	}
}

// unpackedLiterals are the literals the call at site unpacks as keyword arguments.
func (v *callValues) unpackedLiterals(site *Site) []cell {
	var out []cell
	for _, i := range site.ParamOrder {
		p := site.Params[i]
		if p == nil || p.Keyword != "" {
			continue
		}
		source, ok := literal.Unpacked(v.names.lang, p.writtenText())
		if !ok {
			continue
		}
		if c := v.parse(source); c.literal {
			out = append(out, c)
		}
	}
	return out
}

// boundKeyword is the keyword of an args entry of a card (`name` or
// `0|name`) and the variable its pattern binds, "" when it binds none.
func boundKeyword(key, pattern any) (keyword, variable string) {
	keyword, _ = key.(string)
	if _, after, both := strings.Cut(keyword, "|"); both {
		keyword = after
	}
	if p, ok := pattern.(*OMap); ok && keyword != "" {
		variable, _ = p.GetOr("bind").(string)
	}
	return keyword, strings.TrimLeft(variable, "$")
}
