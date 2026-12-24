// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package codeform tells which form of a function a file holds: the one a
// commit changed, or the one it left.
//
// Compile compares the two bodies of every function a commit changed and
// keeps hashes of what tells them apart. A Form holds no source. Judge looks
// for those functions in a file and answers with a State for each.
//
// A body is read as its tokens, without comments or layout, in runs of
// runLength. Runs only the old body has are "gone"; runs only the new body has
// "came". A function of the file is a copy when it shares enough runs with one
// of the bodies, and the share of gone and came runs it has decides its form.
// Judge answers Undecided rather than guess: a caller must never read
// Undecided or Absent as the new form.
package codeform

import (
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
)

// Format names the hashing, the tokens and the thresholds a Form was compiled
// for. Any change to them needs a new name: hashes of two formats never match.
const Format = "scanoss-forms/1"

const (
	runLength = 5  // tokens in a run
	minTokens = 12 // a shorter function says too little
	minRuns   = 2  // gone and came runs a form needs to tell two bodies apart

	// A set of runs is stored whole up to its cap, then as the runs with the
	// lowest hashes, which are an even sample of it.
	maxCommon   = 64
	maxDistinct = 96

	copyShare = 0.5  // of a body's runs a function has when it is a copy of it
	hasShare  = 0.6  // of the gone or came runs, from which the function has them
	lacksMost = 0.25 // of the gone or came runs, up to which it does not
)

// State is the form of one function in a file.
type State string

// The states of a function.
const (
	// Absent: no function of the file is a copy of it.
	Absent State = "absent"
	// Undecided: a copy is there, but it has neither form clearly.
	Undecided State = "undecided"
	// Old: the copy is the form before the commit.
	Old State = "old"
	// New: the copy is the form the commit left.
	New State = "new"
	// Mixed: some functions have the old form and some the new one. Only
	// Combine answers it.
	Mixed State = "mixed"
)

// Combine is the state of a change from the states of its functions. New
// needs every function found to have the new form: one that is undecided
// leaves the change undecided, because it may be the one that matters.
// Functions that are absent do not count, unless all are.
func Combine(states []State) State {
	var before, after, unsure bool
	for _, s := range states {
		switch s {
		case Old:
			before = true
		case New:
			after = true
		case Mixed:
			before, after = true, true
		case Undecided:
			unsure = true
		case Absent:
		}
	}
	switch {
	case before && after:
		return Mixed
	case before:
		return Old
	case unsure:
		return Undecided
	case after:
		return New
	}
	return Absent
}

// Runs is a set of runs: how many it has and the hashes kept of them, sorted.
type Runs struct {
	Count  int
	Hashes []uint32
}

// MarshalJSON writes the count and the hashes as little-endian base64.
func (r Runs) MarshalJSON() ([]byte, error) {
	b := make([]byte, 0, 4*len(r.Hashes))
	for _, h := range r.Hashes {
		b = binary.LittleEndian.AppendUint32(b, h)
	}
	return json.Marshal([2]any{r.Count, base64.RawStdEncoding.EncodeToString(b)})
}

// UnmarshalJSON reads what MarshalJSON writes and refuses a set no Compile
// could have written.
func (r *Runs) UnmarshalJSON(data []byte) error {
	var enc string
	if err := json.Unmarshal(data, &[2]any{&r.Count, &enc}); err != nil {
		return fmt.Errorf("codeform: runs: %w", err)
	}
	b, err := base64.RawStdEncoding.DecodeString(enc)
	if err != nil || len(b)%4 != 0 {
		return fmt.Errorf("codeform: runs: not base64 hashes")
	}
	r.Hashes = nil
	for ; len(b) > 0; b = b[4:] {
		r.Hashes = append(r.Hashes, binary.LittleEndian.Uint32(b))
	}
	if r.Count < len(r.Hashes) || (r.Count > 0) != (len(r.Hashes) > 0) || !slices.IsSorted(r.Hashes) {
		return fmt.Errorf("codeform: runs: %d hashes of %d runs, or not sorted", len(r.Hashes), r.Count)
	}
	return nil
}

func newRuns(set map[uint32]struct{}, limit int) Runs {
	h := make([]uint32, 0, len(set))
	for x := range set {
		h = append(h, x)
	}
	slices.Sort(h)
	return Runs{Count: len(h), Hashes: h[:min(len(h), limit)]}
}

// share is the part of r that set has, from the hashes kept.
func (r Runs) share(set map[uint32]struct{}) float64 {
	if len(r.Hashes) == 0 {
		return 0
	}
	n := 0
	for _, h := range r.Hashes {
		if _, ok := set[h]; ok {
			n++
		}
	}
	return float64(n) / float64(len(r.Hashes))
}

// Form is what tells the two bodies of one changed function apart.
type Form struct {
	Function string `json:"function"`
	// File is the function's path in the repository of the commit.
	File string `json:"file"`
	// Common are the runs of both bodies, Gone of the old one only, Came of
	// the new one only.
	Common Runs `json:"common"`
	Gone   Runs `json:"gone"`
	Came   Runs `json:"came"`
}

// Decides reports whether the form can tell the two bodies apart. One that
// cannot is Undecided wherever its function is found.
func (f Form) Decides() bool { return f.Gone.Count >= minRuns && f.Came.Count >= minRuns }

// Compile returns the form of every function that both versions of a file
// have and whose bodies differ, in the order of the old file. Of functions with
// one name, such as overloads, the ones that changed are paired by likeness.
func Compile(path string, before, after []byte) ([]Form, error) {
	was, err := Functions(path, before)
	if err != nil {
		return nil, err
	}
	is, err := Functions(path, after)
	if err != nil {
		return nil, err
	}
	next := map[string][]Function{}
	for _, f := range is {
		next[f.Name] = append(next[f.Name], f)
	}
	names := map[string]int{}
	for _, f := range was {
		names[f.Name]++
	}
	// The ones that did not change go first, so that none is paired with another.
	was = slices.DeleteFunc(was, func(o Function) bool {
		same := func(n Function) bool { return maps.Equal(o.runs, n.runs) }
		if i := slices.IndexFunc(next[o.Name], same); i >= 0 {
			next[o.Name] = slices.Delete(next[o.Name], i, i+1)
			return true
		}
		return false
	})
	var out []Form
	for _, o := range was {
		if o.Name == "" {
			continue
		}
		best, shared := -1, 0
		if names[o.Name] > 1 || len(next[o.Name]) > 1 {
			for i, n := range next[o.Name] {
				if c := common(o, n); c > shared {
					best, shared = i, c
				}
			}
		} else if len(next[o.Name]) == 1 {
			best = 0
		}
		if best < 0 {
			continue
		}
		out = append(out, form(path, o, next[o.Name][best]))
		next[o.Name] = slices.Delete(next[o.Name], best, best+1)
	}
	return out, nil
}

func common(a, b Function) int {
	n := 0
	for h := range a.runs {
		if _, ok := b.runs[h]; ok {
			n++
		}
	}
	return n
}

func form(path string, o, n Function) Form {
	common, gone, came := map[uint32]struct{}{}, map[uint32]struct{}{}, map[uint32]struct{}{}
	for h := range o.runs {
		if _, ok := n.runs[h]; ok {
			common[h] = struct{}{}
		} else {
			gone[h] = struct{}{}
		}
	}
	for h := range n.runs {
		if _, ok := o.runs[h]; !ok {
			came[h] = struct{}{}
		}
	}
	return Form{Function: o.Name, File: path, Common: newRuns(common, maxCommon), Gone: newRuns(gone, maxDistinct), Came: newRuns(came, maxDistinct)}
}

// Match is a form's state in a file, and where its copy is. Function, StartLine
// and EndLine are zero when the state is Absent.
type Match struct {
	State              State
	Function           string
	StartLine, EndLine int
}

// Judge finds the copy of f among functions and says which form it has. The
// closest copy decides, except that a file which also has a copy with the old
// form is not New: that copy is returned as Undecided.
func Judge(f Form, functions []Function) Match {
	best, bestShare := Match{State: Absent}, 0.0
	var old Match
	for _, fn := range functions {
		common, gone, came := f.Common.share(fn.runs), f.Gone.share(fn.runs), f.Came.share(fn.runs)
		share := max(bodyShare(common, f.Common, gone, f.Gone), bodyShare(common, f.Common, came, f.Came))
		if share < copyShare {
			continue
		}
		m := Match{State: Undecided, Function: fn.Name, StartLine: fn.StartLine, EndLine: fn.EndLine}
		if f.Decides() {
			switch {
			case gone >= hasShare && came <= lacksMost:
				m.State, old = Old, m
			case came >= hasShare && gone <= lacksMost:
				m.State = New
			}
		}
		if share > bestShare {
			best, bestShare = m, share
		}
	}
	if best.State == New && old.State != "" {
		return old
	}
	return best
}

// bodyShare is the part of one body's runs a function has: the common runs and
// the runs of its own.
func bodyShare(common float64, c Runs, own float64, o Runs) float64 {
	if c.Count+o.Count == 0 {
		return 0
	}
	return (common*float64(c.Count) + own*float64(o.Count)) / float64(c.Count+o.Count)
}
