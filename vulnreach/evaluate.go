// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

// Facts answers the leaves of a condition tree from what a stitched closure
// shows. Each answer carries a short detail for the report.
type Facts interface {
	CallPresent(symbol string) (Outcome, string)
	ArgValue(a *ArgValue) (Outcome, string)
}

// Leaf condition kinds of a ConditionResult.
const (
	KindCallPresent = "call_present"
	KindArgValue    = "arg_value"
)

// ConditionResult is the outcome of one leaf condition.
type ConditionResult struct {
	Kind string `json:"kind"`
	// Subject is the symbol, or the function and argument an arg_value reads
	// ("yaml.(load)#2 keyword Loader").
	Subject string  `json:"subject"`
	Outcome Outcome `json:"outcome"`
	Detail  string  `json:"detail,omitempty"`
	// Sites are the reachable calls an arg_value read, with the value each
	// passes and its outcome.
	Sites []ConditionSite `json:"sites,omitempty"`
}

// siteFacts is a Facts that also says which calls an arg_value read.
type siteFacts interface {
	argSites(a *ArgValue) []ConditionSite
}

// Evaluate reports the tree's outcome and the outcome of every leaf, in tree
// order. A nil tree has no conditions to fail: it is Met with no results.
func (c *Condition) Evaluate(f Facts) (Outcome, []ConditionResult) {
	if c == nil {
		return Met, nil
	}
	var results []ConditionResult
	return c.eval(f, &results), results
}

func (c *Condition) eval(f Facts, results *[]ConditionResult) Outcome {
	switch {
	case c.Any != nil:
		return combine(c.Any, f, results, Met, NotMet)
	case c.All != nil:
		return combine(c.All, f, results, NotMet, Met)
	case c.Not != nil:
		switch c.Not.eval(f, results) {
		case Met:
			return NotMet
		case NotMet:
			return Met
		}
		return Undetermined
	case c.CallPresent != "":
		o, detail := f.CallPresent(c.CallPresent)
		*results = append(*results, ConditionResult{Kind: KindCallPresent, Subject: c.CallPresent, Outcome: o, Detail: detail})
		return o
	case c.ArgValue != nil:
		o, detail := f.ArgValue(c.ArgValue)
		result := ConditionResult{Kind: KindArgValue, Subject: c.ArgValue.subject(), Outcome: o, Detail: detail}
		if sf, ok := f.(siteFacts); ok {
			result.Sites = sf.argSites(c.ArgValue)
		}
		*results = append(*results, result)
		return o
	}
	// An empty node cannot come from a parsed card; it decides nothing.
	return Undetermined
}

// combine folds children: decided is the outcome one child settles alone
// (met for any, not_met for all), rest the one every child must agree on.
// Every child is evaluated so that each leaf is reported.
func combine(children []Condition, f Facts, results *[]ConditionResult, decided, rest Outcome) Outcome {
	out := rest
	for i := range children {
		switch o := children[i].eval(f, results); {
		case o == decided:
			out = decided
		case o == Undetermined && out == rest:
			out = Undetermined
		}
	}
	return out
}

func (a *ArgValue) subject() string {
	s := a.Target
	if a.Keyword != "" {
		s += " keyword " + a.Keyword
	}
	if a.Index != nil {
		s += " index " + itoa(*a.Index)
	}
	if a.Property != "" {
		s += " property " + a.Property
	}
	return s
}
