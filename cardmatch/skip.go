// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"strings"
)

// SkippedCard is a card, or a whole card file, that Load left out because it
// could not read it: under Options.SkipBadCards any such card, and always a
// flow card with a key or value this reader does not know, or of a language
// it cannot run a flow on. A flow card Match cannot evaluate is dropped from
// then on and recorded too.
type SkippedCard struct {
	// File is the card file's path under the cards directory.
	File string
	// Rule is the rule the card names, "" for a whole card file or a card
	// that names none.
	Rule string
	// Reason is why the card could not be read.
	Reason string
}

// Skipped returns the cards Load left out and Match dropped (SkippedCard),
// in the order they were met.
func (a *Assets) Skipped() []SkippedCard {
	a.opts.skipMu.Lock()
	defer a.opts.skipMu.Unlock()
	return append([]SkippedCard(nil), a.opts.skipped...)
}

// tryCard loads one card or card file with load: the file at path, rel
// under the cards directory. Under SkipBadCards a card load cannot read (an
// error, or a malformed value that makes it panic) is left out and
// recorded, and tryCard returns nil; otherwise load's error is returned and
// a panic propagates.
func (s *settings) tryCard(path, rel, rule string, load func() error) error {
	if !s.skipBad {
		return load()
	}
	err := func() (err error) {
		defer func() {
			if r := recover(); r != nil {
				err = fmt.Errorf("%v", r)
			}
		}()
		return load()
	}()
	if err != nil {
		s.skip(path, rel, rule, err)
	}
	return nil
}

// skip records the card of rule in the file at path (rel) as left out for err.
func (s *settings) skip(path, rel, rule string, err error) {
	reason := strings.TrimPrefix(err.Error(), path+": ")
	s.skipped = append(s.skipped, SkippedCard{File: rel, Rule: rule, Reason: reason})
}

// cardRule is the rule a card names, "" when it names none.
func cardRule(c any) string {
	if m, ok := c.(*OMap); ok {
		return asOr[string](m.GetOr("rule"))
	}
	return ""
}
