// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"strings"
)

// SkippedCard is a card, or a whole card file, that Load left out under
// Options.SkipBadCards because it could not read it.
type SkippedCard struct {
	// File is the card file's path under the cards directory.
	File string
	// Rule is the rule the card names, "" for a whole card file or a card
	// that names none.
	Rule string
	// Reason is why the card could not be read.
	Reason string
}

// Skipped returns the cards Load left out under Options.SkipBadCards, in
// the order it met them.
func (a *Assets) Skipped() []SkippedCard {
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
		reason := strings.TrimPrefix(err.Error(), path+": ")
		s.skipped = append(s.skipped, SkippedCard{File: rel, Rule: rule, Reason: reason})
	}
	return nil
}

// cardRule is the rule a card names, "" when it names none.
func cardRule(c any) string {
	if m, ok := c.(*OMap); ok {
		return asOr[string](m.GetOr("rule"))
	}
	return ""
}
