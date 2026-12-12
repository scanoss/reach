// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"fmt"
	"sort"
	"strconv"
)

// Outcome is the value of a condition, three-valued: a condition that cannot
// be decided from the call graph is Undetermined, which is neither a yes nor
// a no.
type Outcome string

// The outcomes. Met and NotMet are decisions; Undetermined is a lack of one.
const (
	Met          Outcome = "met"
	NotMet       Outcome = "not_met"
	Undetermined Outcome = "undetermined"
)

// Condition is a node of a card's condition tree. Exactly one field is set.
type Condition struct {
	// Any is met when one child is met, not met when all are, else undetermined.
	Any []Condition
	// All is met when every child is, not met when one is not, else undetermined.
	All []Condition
	// Not negates its child; undetermined stays undetermined.
	Not *Condition
	// CallPresent names a symbol: met when the application and its closure
	// call it anywhere, from an entry-rooted function.
	CallPresent string
	// ArgValue tests the argument callers pass a function.
	ArgValue *ArgValue
}

// ArgValue is the arg_value condition: the value callers pass to one
// argument of Target.
type ArgValue struct {
	// Target is the function key of the called function.
	Target string
	// Index is the 0-based position of the argument; nil when only the
	// Keyword is known.
	Index *int
	// Keyword is the parameter's name, the name a keyword argument is passed
	// under. A card that gives both matches a call that passes the argument
	// either way; with the keyword alone a positional call cannot be matched.
	Keyword string
	// Property selects a boolean key in a direct npm options object at Index.
	Property string
	// In lists the values that make the condition met; NotIn lists values
	// that make it not met. A value in neither list decides the other way
	// round when only one list is given: with In alone, any other value is
	// not met; with NotIn alone, any other value is met.
	In    []string
	NotIn []string
	// IfAbsent is the outcome when a call does not pass the argument.
	// Undetermined when unset: a default the callee applies is not known here.
	IfAbsent Outcome
	// Nonconstant is the outcome when the argument's value is not a constant
	// the analysis can read. Undetermined when unset.
	Nonconstant Outcome
}

// walk calls fn for the node and every descendant.
func (c *Condition) walk(fn func(*Condition)) {
	if c == nil {
		return
	}
	fn(c)
	for i := range c.Any {
		c.Any[i].walk(fn)
	}
	for i := range c.All {
		c.All[i].walk(fn)
	}
	c.Not.walk(fn)
}

// Symbols returns the call_present symbols and arg_value targets the tree
// names, sorted.
func (c *Condition) Symbols() (callPresent, argTargets []string) {
	seenCall, seenArg := map[string]bool{}, map[string]bool{}
	c.walk(func(n *Condition) {
		if n.CallPresent != "" && !seenCall[n.CallPresent] {
			seenCall[n.CallPresent] = true
			callPresent = append(callPresent, n.CallPresent)
		}
		if n.ArgValue != nil && !seenArg[n.ArgValue.Target] {
			seenArg[n.ArgValue.Target] = true
			argTargets = append(argTargets, n.ArgValue.Target)
		}
	})
	sort.Strings(callPresent)
	sort.Strings(argTargets)
	return callPresent, argTargets
}

// fieldError is a malformed value at a path inside a card.
type fieldError struct {
	path string
	msg  string
}

func (e *fieldError) Error() string { return e.path + ": " + e.msg }

func errAt(path, format string, args ...any) error {
	return &fieldError{path: path, msg: fmt.Sprintf(format, args...)}
}

// parseCondition reads a condition tree from plain values.
func parseCondition(path string, v any) (Condition, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return Condition{}, errAt(path, "want a mapping with one of any, all, not, call_present, arg_value, got %s", describe(v))
	}
	if len(m) != 1 {
		return Condition{}, errAt(path, "a condition has exactly one of any, all, not, call_present, arg_value, got %d keys", len(m))
	}
	for key, val := range m {
		p := path + "." + key
		switch key {
		case "any", "all":
			list, ok := val.([]any)
			if !ok || len(list) == 0 {
				return Condition{}, errAt(p, "want a non-empty list of conditions")
			}
			children := make([]Condition, len(list))
			for i, item := range list {
				c, err := parseCondition(fmt.Sprintf("%s[%d]", p, i), item)
				if err != nil {
					return Condition{}, err
				}
				children[i] = c
			}
			if key == "any" {
				return Condition{Any: children}, nil
			}
			return Condition{All: children}, nil
		case "not":
			c, err := parseCondition(p, val)
			if err != nil {
				return Condition{}, err
			}
			return Condition{Not: &c}, nil
		case "call_present":
			s, ok := val.(string)
			if !ok || s == "" {
				return Condition{}, errAt(p, "want a symbol")
			}
			return Condition{CallPresent: s}, nil
		case "arg_value":
			a, err := parseArgValue(p, val)
			if err != nil {
				return Condition{}, err
			}
			return Condition{ArgValue: a}, nil
		default:
			return Condition{}, errAt(path, "unknown condition %q: want any, all, not, call_present or arg_value", key)
		}
	}
	return Condition{}, errAt(path, "empty condition")
}

var argValueKeys = map[string]bool{"target": true, "index": true, "keyword": true, "property": true, "in": true, "not_in": true, "if_absent": true, "nonconstant": true}

func parseArgValue(path string, v any) (*ArgValue, error) {
	m, ok := v.(map[string]any)
	if !ok {
		return nil, errAt(path, "want a mapping, got %s", describe(v))
	}
	for key := range m {
		if !argValueKeys[key] {
			return nil, errAt(path+"."+key, "unknown key")
		}
	}
	a := &ArgValue{}
	target, ok := m["target"].(string)
	if !ok || target == "" {
		return nil, errAt(path+".target", "want the function key of the called function")
	}
	a.Target = target
	idx, hasIndex := m["index"]
	kw, hasKeyword := m["keyword"]
	if !hasIndex && !hasKeyword {
		return nil, errAt(path, "at least one of index and keyword")
	}
	if hasIndex {
		n, ok := idx.(int64)
		if !ok || n < 0 || int64(int(n)) != n {
			return nil, errAt(path+".index", "want a non-negative integer, got %s", describe(idx))
		}
		i := int(n)
		a.Index = &i
	}
	if hasKeyword {
		s, ok := kw.(string)
		if !ok || s == "" {
			return nil, errAt(path+".keyword", "want an argument name")
		}
		a.Keyword = s
	}
	var err error
	if a.In, err = stringList(path+".in", m["in"]); err != nil {
		return nil, err
	}
	if a.NotIn, err = stringList(path+".not_in", m["not_in"]); err != nil {
		return nil, err
	}
	if len(a.In) == 0 && len(a.NotIn) == 0 {
		return nil, errAt(path, "at least one of in and not_in")
	}
	if a.IfAbsent, err = parseOutcome(path+".if_absent", m["if_absent"]); err != nil {
		return nil, err
	}
	if a.Nonconstant, err = parseOutcome(path+".nonconstant", m["nonconstant"]); err != nil {
		return nil, err
	}
	if raw, ok := m["property"]; ok {
		a.Property, _ = raw.(string)
		if a.Index == nil || hasKeyword || !simpleProperty(a.Property) {
			return nil, errAt(path+".property", "want a simple property name with index and no keyword")
		}
		for _, values := range [][]string{a.In, a.NotIn} {
			for _, value := range values {
				if value != "true" && value != "false" {
					return nil, errAt(path, "property comparisons require boolean values")
				}
			}
		}
		for _, value := range a.In {
			if matchesAny(value, a.NotIn) {
				return nil, errAt(path, "property value %s appears in both in and not_in", value)
			}
		}
		if a.IfAbsent != Undetermined || a.Nonconstant != Undetermined {
			return nil, errAt(path, "property requires undetermined if_absent and nonconstant")
		}
	}
	return a, nil
}

func parseOutcome(path string, v any) (Outcome, error) {
	if v == nil {
		return Undetermined, nil
	}
	s, _ := v.(string)
	switch o := Outcome(s); o {
	case Met, NotMet, Undetermined:
		return o, nil
	}
	return "", errAt(path, "want met, not_met or undetermined, got %s", describe(v))
}

// stringList reads an optional list of scalars as strings; YAML reads
// True or 3 unquoted, and a value list names them as written.
func stringList(path string, v any) ([]string, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errAt(path, "want a list, got %s", describe(v))
	}
	out := make([]string, len(list))
	for i, item := range list {
		switch x := item.(type) {
		case string:
			out[i] = x
		case int64, float64, bool:
			out[i] = fmt.Sprint(x)
		default:
			return nil, errAt(fmt.Sprintf("%s[%d]", path, i), "want a scalar, got %s", describe(item))
		}
	}
	return out, nil
}

func describe(v any) string {
	switch v.(type) {
	case nil:
		return "nothing"
	case map[string]any:
		return "a mapping"
	case []any:
		return "a list"
	case string:
		return "a string"
	case bool:
		return "a boolean"
	case int64, float64:
		return "a number"
	}
	return fmt.Sprintf("%T", v)
}

func itoa(n int) string { return strconv.Itoa(n) }
