// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

// Card files v4 (format: scanoss-cards/4): a v3 card file that may also hold
// flow cards and first_of cards, and whose JavaScript arguments read
// TypeScript casts. A flow card names its sources by rule metadata instead of
// listing them: its sources are the findings of every rule of the same
// language whose metadata block has the given fields, wherever those rules'
// cards match, with every condition the cards set; or, when from is a call
// pattern (as to is), the calls it matches. to and sanitizers are call
// patterns on every language a flow card runs on. A ruleset with flow cards
// is matched in two phases: every other card first, then the flow cards from
// their sources.

import (
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
)

// CardsFormatV4 is the format key of a v4 card file.
const CardsFormatV4 = "scanoss-cards/4"

const (
	// flowCrossFile follows the value across functions and files.
	flowCrossFile    = "cross-file"
	flowSameFunction = "same-function"
	keyFlow          = "flow"
)

var (
	flowCardKeys = setOf("rule", keyFlow, "note")
	flowKeys     = setOf("from", "to", "sanitizers", "mode", "arg")
	flowFromKeys = func() map[string]bool { // rules, or the keys of a call pattern
		m := setOf("rules")
		for k := range callKeys {
			m[k] = true
		}
		return m
	}()
	// flowLanguages are the languages whose fragments carry the value flow
	// trees a flow follows.
	flowLanguages = setOf(ecosystemPython, jsLanguage, "typescript")
	// siteConsumerKeys are the keys of a site card's consumer that no call
	// pattern has.
	siteConsumerKeys = setOf("via", "callee_regex", "arg_pattern", "use", "constraints", "producers")
)

// unknownFlowError is a key or value of a flow card this reader does not
// know, or a language it cannot run a flow on: Load skips the card
// (Assets.Skipped), since a newer ruleset may use it.
type unknownFlowError struct{ msg string }

func (e unknownFlowError) Error() string { return e.msg }

func unknownFlow(format string, a ...any) error {
	return unknownFlowError{fmt.Sprintf(format, a...)}
}

// isUnknownFlow reports whether err is an unknownFlowError.
func isUnknownFlow(err error) bool {
	var u unknownFlowError
	return errors.As(err, &u)
}

// loadFlow loads flow card c of file f.
func (s *settings) loadFlow(c *OMap, f cardFile, files []cardFile, table map[string]ruleInfo, pending map[string]bool) (*flowCard, error) {
	rule := asOr[string](c.GetOr("rule"))
	if !f.v4 {
		return nil, fmt.Errorf("%s: flow card %s: flow cards need format %s", f.path, rule, CardsFormatV4)
	}
	if unk := unknownKeys(c, flowCardKeys); len(unk) > 0 {
		return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, unknownFlow("unknown keys %v", unk))
	}
	info, known := table[rule]
	if !known {
		return nil, fmt.Errorf("%s: flow card %s: no rule with this id in the file's rules table", f.path, rule)
	}
	lang := s.languageOf(f.path)
	if err := info.sameLanguage(f.path, lang, rule); err != nil {
		return nil, err
	}
	flow, ok := c.GetOr(keyFlow).(*OMap)
	if !ok {
		return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, unknownFlow("flow is not a mapping"))
	}
	if unk := unknownKeys(flow, flowKeys); len(unk) > 0 {
		return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, unknownFlow("unknown keys in flow %v", unk))
	}
	mode := flowCrossFile
	if m, has := flow.Get("mode"); has {
		if mode, _ = m.(string); mode != flowCrossFile && mode != flowSameFunction {
			return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, unknownFlow("mode %s, want %s or %s", pyRepr(m), flowCrossFile, flowSameFunction))
		}
	}
	if a, has := flow.Get("arg"); has {
		if _, isInt := a.(int64); !isInt {
			return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, unknownFlow("arg %s, want an argument index", pyRepr(a)))
		}
	}
	if mode == flowSameFunction && flow.Has("sanitizers") {
		return nil, fmt.Errorf("%s: flow card %s: sanitizers end a cross-file flow; mode %s has none", f.path, rule, flowSameFunction)
	}
	if !flow.Has("to") {
		return nil, fmt.Errorf("%s: flow card %s: flow has no to", f.path, rule)
	}
	want, call, err := flowFrom(flow.GetOr("from"))
	if err == nil {
		err = checkFlowPattern("to", flow.GetOr("to"))
	}
	if san, has := flow.Get("sanitizers"); has && err == nil {
		err = checkFlowPattern("sanitizers", san)
	}
	if err != nil {
		return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, err)
	}
	var sources map[string]bool
	if want != nil {
		if sources, err = flowSources(want, lang, files, table, pending); err != nil {
			return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, err)
		}
	}
	if !flowLanguages[lang] {
		// A reader that cannot run a flow on this language skips the card:
		// a later reader may run it, from the same file.
		return nil, fmt.Errorf("%s: flow card %s: %w", f.path, rule, unknownFlow("flow cards do not run on cards/%s in this reader", lang))
	}
	san, _ := flow.Get("sanitizers")
	fc := &flowCard{rule: rule, sources: sources, from: call, spec: flowSpec{crossFile: mode == flowCrossFile, sanitizers: san}}
	fc.target = callSink(flow)
	fc.card = &Card{
		Raw: omap("rule", rule), Rule: rule, Match: omap("flows_to", fc.target), Metadata: info.Meta,
		Taint: info.Taint, File: f.rel,
	}
	return fc, nil
}

// checkFlowPattern checks that v, a flow card's to or sanitizers (key), is a
// call pattern: a mapping of call pattern keys, its any alternatives too.
func checkFlowPattern(key string, v any) error {
	m, ok := v.(*OMap)
	if !ok {
		if l, isList := v.([]any); isList && len(l) > 0 {
			if c, isMap := l[0].(*OMap); isMap && hasConsumerKey(c) {
				return fmt.Errorf("%s is a call pattern, not a list of consumers", key)
			}
		}
		return unknownFlow("%s is not a call pattern", key)
	}
	var consumer []string
	for _, k := range m.Keys {
		if ks, _ := k.(string); siteConsumerKeys[ks] {
			consumer = append(consumer, ks)
		}
	}
	if len(consumer) > 0 {
		return fmt.Errorf("%s: %s are consumer keys; a flow card's %s is a call pattern", key, strings.Join(consumer, ", "), key)
	}
	for _, alt := range listOf(m.GetOr(strAny)) {
		if err := checkFlowPattern(key, alt); err != nil {
			return err
		}
	}
	if unk := unknownPatternKeys(m, true); len(unk) > 0 {
		return unknownFlow("unknown keys in %s %v", key, unk)
	}
	if bad := badCallValue(m); bad != "" {
		return unknownFlow("%s: %s", key, bad)
	}
	return nil
}

// hasConsumerKey reports whether m holds a key of a site card's consumer.
func hasConsumerKey(m *OMap) bool {
	for _, k := range m.Keys {
		if ks, _ := k.(string); siteConsumerKeys[ks] {
			return true
		}
	}
	return false
}

// unknownPatternKeys are the keys no pattern has in call pattern (call) or
// value pattern v, its alternatives, negations, receiver and arguments.
func unknownPatternKeys(v any, call bool) []string {
	m, ok := v.(*OMap)
	if !ok {
		return nil
	}
	allowed := valueKeys
	if call {
		allowed = callKeys
	}
	out := unknownKeys(m, allowed)
	for _, k := range []string{strAny, "not"} {
		if x, has := m.Get(k); has {
			for _, alt := range asList(x) {
				out = append(out, unknownPatternKeys(alt, call)...)
			}
		}
	}
	if !call {
		return append(out, unknownPatternKeys(m.GetOr("from"), true)...)
	}
	out = append(out, unknownPatternKeys(m.GetOr("receiver"), false)...)
	out = append(out, unknownPatternKeys(m.GetOr("any_arg"), false)...)
	if args, isMap := m.GetOr("args").(*OMap); isMap {
		for _, a := range args.Vals {
			out = append(out, unknownPatternKeys(a, false)...)
		}
	}
	for _, k := range []string{"inside", "not_inside"} {
		if x, has := m.Get(k); has {
			for _, p := range asList(x) {
				out = append(out, unknownPatternKeys(p, true)...)
			}
		}
	}
	if x, has := m.Get("flows_to"); has {
		for _, t := range asList(x) {
			if tm, isMap := t.(*OMap); isMap {
				out = append(out, unknownKeys(tm, flowsToKeys)...)
				out = append(out, unknownPatternKeys(tm.GetOr("to"), true)...)
			}
		}
	}
	return out
}

// Value shapes of call and value pattern keys: badCallValue and
// badValueValue name the first value a key of a flow card's pattern cannot
// take, "" when there is none. Key names are checked by unknownPatternKeys.
var (
	callStrings  = setOf("call", "new", strType, "method", "cast", "assigned_type")
	callString   = setOf("method_regex", "assigned", "bind_method")
	callBools    = setOf("super", "stored")
	callInts     = setOf("min_count", "element")
	callPatterns = setOf("not", "inside", "not_inside")
	valueString  = setOf("var", "bind", "regex", "init_search", "member")
	valueStrings = setOf(strTaint, "resolves", "literal_in", strType, "number", "const", "via")
	valueBools   = setOf("string", "string_var", keyDeep)
)

func badCallValue(v any) string {
	m, ok := v.(*OMap)
	if !ok {
		return fmt.Sprintf("call pattern %s is not a mapping", pyRepr(v))
	}
	for i, kAny := range m.Keys {
		k, x := pyStr(kAny), m.Vals[i]
		bad := ""
		switch {
		case callStrings[k]:
			bad = notStrings(x)
		case callString[k]:
			bad = notString(x)
		case callBools[k]:
			bad = notBool(x)
		case callInts[k]:
			bad = notInt(x)
		case k == "arity":
			bad = notArity(x)
		case k == "when":
			if x != any("before") && x != any("after") {
				bad = "want before or after"
			}
		case k == "args":
			bad = badArgs(x)
		case k == "any_arg" || k == "receiver":
			bad = badValueValue(x)
		case k == strAny:
			bad = notList(x, badCallValue)
		case callPatterns[k]:
			bad = oneOrList(x, badCallValue)
		case k == "flows_to":
			bad = oneOrList(x, badFlowsTo)
		}
		if bad != "" {
			return fmt.Sprintf("%s %s: %s", k, pyRepr(x), bad)
		}
	}
	return ""
}

func badValueValue(v any) string {
	if _, isStr := v.(string); isStr {
		return "" // var shorthand
	}
	m, ok := v.(*OMap)
	if !ok {
		return fmt.Sprintf("value pattern %s is not a mapping", pyRepr(v))
	}
	for i, kAny := range m.Keys {
		k, x := pyStr(kAny), m.Vals[i]
		bad := ""
		switch {
		case valueString[k]:
			bad = notString(x)
		case valueStrings[k]:
			bad = notStrings(x)
		case valueBools[k]:
			bad = notBool(x)
		case k == strLiteral:
			bad = notScalars(x)
		case k == "from":
			bad = badCallValue(x)
		case k == "not":
			bad = oneOrList(x, badValueValue)
		case k == strAny:
			bad = notList(x, badValueValue)
		}
		if bad != "" {
			return fmt.Sprintf("%s %s: %s", k, pyRepr(x), bad)
		}
	}
	return ""
}

// badArgs: args maps a position, a keyword or "position|keyword" to a value pattern.
func badArgs(v any) string {
	m, ok := v.(*OMap)
	if !ok {
		return "want a mapping of arguments"
	}
	for i, k := range m.Keys {
		if ks, isStr := k.(string); isStr {
			if pos, _, both := strings.Cut(ks, "|"); both && notInt(numberOrText(pos)) != "" {
				return "argument key " + ks
			}
		} else if _, isInt := k.(int64); !isInt {
			return "argument key " + pyRepr(k)
		}
		if bad := badValueValue(m.Vals[i]); bad != "" {
			return bad
		}
	}
	return ""
}

func badFlowsTo(v any) string {
	m, ok := v.(*OMap)
	if !ok {
		return "want a mapping"
	}
	if a, has := m.Get("arg"); has {
		switch a.(type) {
		case int64, string:
		default:
			return "arg " + pyRepr(a)
		}
	}
	return badCallValue(m.GetOr("to"))
}

func numberOrText(s string) any {
	if n, err := strconv.ParseInt(s, 10, 64); err == nil {
		return n
	}
	return s
}

func notString(v any) string {
	if _, ok := v.(string); !ok {
		return "want a string"
	}
	return ""
}

func notStrings(v any) string {
	for _, x := range asList(v) {
		if _, ok := x.(string); !ok {
			return "want a string or a list of strings"
		}
	}
	return ""
}

func notBool(v any) string {
	if _, ok := v.(bool); !ok {
		return "want true or false"
	}
	return ""
}

func notInt(v any) string {
	if _, ok := v.(int64); !ok {
		return "want an integer"
	}
	return ""
}

func notArity(v any) string {
	l, isList := v.([]any)
	if !isList {
		return notInt(v)
	}
	if len(l) == 0 || len(l) > 2 || notInt(l[0]) != "" || len(l) == 2 && l[1] != nil && notInt(l[1]) != "" {
		return "want an integer or [min, max]"
	}
	return ""
}

func notScalars(v any) string {
	for _, x := range asList(v) {
		switch x.(type) {
		case *OMap, []any:
			return "want a scalar or a list of scalars"
		}
	}
	return ""
}

func notList(v any, bad func(any) string) string {
	l, ok := v.([]any)
	if !ok {
		return "want a list"
	}
	for _, x := range l {
		if b := bad(x); b != "" {
			return b
		}
	}
	return ""
}

func oneOrList(v any, bad func(any) string) string {
	for _, x := range asList(v) {
		if b := bad(x); b != "" {
			return b
		}
	}
	return ""
}

// flowFrom reads from: {rules: {field: value, ...}} (want) or a call
// pattern (call), never both.
func flowFrom(v any) (want, call *OMap, err error) {
	from, ok := v.(*OMap)
	if !ok {
		return nil, nil, unknownFlow("from is not a mapping")
	}
	if unk := unknownKeys(from, flowFromKeys); len(unk) > 0 {
		return nil, nil, unknownFlow("unknown keys in from %v", unk)
	}
	if !from.Has("rules") {
		if from.Len() == 0 {
			return nil, nil, fmt.Errorf("from holds neither rules nor a call pattern")
		}
		if unk := unknownPatternKeys(from, true); len(unk) > 0 {
			return nil, nil, unknownFlow("unknown keys in from %v", unk)
		}
		if bad := badCallValue(from); bad != "" {
			return nil, nil, unknownFlow("from: %s", bad)
		}
		return nil, from, nil
	}
	if from.Len() > 1 {
		return nil, nil, fmt.Errorf("from holds rules and a call pattern; it takes one")
	}
	want, ok = from.GetOr("rules").(*OMap)
	if !ok {
		return nil, nil, unknownFlow("from.rules is not a mapping")
	}
	if want.Len() == 0 {
		return nil, nil, fmt.Errorf("from.rules is not a non-empty mapping")
	}
	for i, k := range want.Keys {
		if bad := notScalars(want.Vals[i]); bad != "" {
			return nil, nil, unknownFlow("from.rules %s %s: %s", pyRepr(k), pyRepr(want.Vals[i]), bad)
		}
	}
	return want, nil, nil
}

// metaHas: the metadata block holds every field of want with its value, or
// one of its values when want lists them.
func metaHas(meta, want *OMap) bool {
	for i, k := range want.Keys {
		v, ok := meta.Get(pyStr(k))
		if !ok {
			return false
		}
		alts, isList := want.Vals[i].([]any)
		if !isList {
			alts = []any{want.Vals[i]}
		}
		hit := false
		for _, a := range alts {
			hit = hit || pyRepr(v) == pyRepr(a)
		}
		if !hit {
			return false
		}
	}
	return true
}

// flowSources are the rules of language lang whose metadata has want, but
// pending ones. Each must have a card other than a flow card.
func flowSources(want *OMap, lang string, files []cardFile, table map[string]ruleInfo, pending map[string]bool) (map[string]bool, error) {
	carded := map[string]bool{} // selected rule -> it has a card
	for _, f := range files {
		if rules, _ := f.doc.GetOr("rules").(*OMap); rules != nil {
			for _, k := range rules.Keys {
				id, _ := k.(string)
				if info := table[id]; info.Lang == lang && metaHas(info.Meta, want) && !pending[id] {
					carded[id] = false
				}
			}
		}
	}
	if len(carded) == 0 {
		return nil, fmt.Errorf("from selects no rule (%s, language %q)", pyRepr(want), lang)
	}
	for _, f := range files {
		for _, cAny := range listOf(f.doc.GetOr("cards")) {
			if c, ok := cAny.(*OMap); ok && !c.Has(keyFlow) {
				for _, id := range cardRules(c, f.v4) {
					if _, sel := carded[id]; sel {
						carded[id] = true
					}
				}
			}
		}
	}
	var none []string
	for id, has := range carded {
		if !has {
			none = append(none, id)
		}
	}
	if len(none) > 0 {
		sort.Strings(none)
		return nil, fmt.Errorf("selected rules with no card: %s", strings.Join(none, ", "))
	}
	return carded, nil
}

// callSink is the flows_to target of a flow with a call sink.
func callSink(flow *OMap) *OMap {
	arg := flow.GetOr("arg")
	if !flow.Has("arg") {
		arg = int64(0)
	}
	return omap("arg", arg, "to", flow.GetOr("to"))
}

// v4Card prepares card c of a v4 file: it rewrites `receiver: false` and fails a
// hand card whose patterns hold a key or value this reader does not know.
func v4Card(c *OMap, path, rule string) error {
	noReceiverCards(c)
	if c.Has("site") {
		return nil
	}
	if bad := handPatternError(c); bad != "" {
		return fmt.Errorf("%s: bad card %s: %s", path, rule, bad)
	}
	return nil
}

// noReceiverCards rewrites `receiver: false` in the call patterns of card c
// of a v4 file into `not: {method_regex: '^', receiver: {regex: '.'}}`: a
// call written without a receiver.
func noReceiverCards(c *OMap) {
	for _, k := range []string{"match", "with", "without", "optional", "not_in"} {
		noReceiverCall(c.GetOr(k))
	}
	if st, ok := c.GetOr("store").(*OMap); ok {
		noReceiverValue(st.GetOr("receiver"))
		noReceiverValue(st.GetOr("value"))
	}
	if fl, ok := c.GetOr(keyFlow).(*OMap); ok {
		for _, k := range []string{"from", "to", "sanitizers"} {
			noReceiverCall(fl.GetOr(k))
		}
	}
}

func noReceiverCall(v any) {
	if l, ok := v.([]any); ok {
		for _, x := range l {
			noReceiverCall(x)
		}
		return
	}
	m, ok := v.(*OMap)
	if !ok {
		return
	}
	for _, k := range []string{strAny, "not", "inside", "not_inside"} {
		noReceiverCall(m.GetOr(k))
	}
	for _, t := range asList(m.GetOr("flows_to")) {
		if tm, isMap := t.(*OMap); isMap {
			noReceiverCall(tm.GetOr("to"))
		}
	}
	noReceiverValue(m.GetOr("receiver"))
	noReceiverValue(m.GetOr("any_arg"))
	if args, isMap := m.GetOr("args").(*OMap); isMap {
		for _, a := range args.Vals {
			noReceiverValue(a)
		}
	}
	if r, has := m.Get("receiver"); !has || r != any(false) {
		return
	}
	m.del("receiver")
	idiom := omap("method_regex", "^", "receiver", omap("regex", "."))
	switch n := m.GetOr("not"); l := n.(type) {
	case []any:
		m.Set("not", append(append([]any{}, l...), idiom))
	default:
		if pyTruthy(n) {
			m.Set("not", []any{n, idiom})
		} else {
			m.Set("not", idiom)
		}
	}
}

func noReceiverValue(v any) {
	if l, ok := v.([]any); ok {
		for _, x := range l {
			noReceiverValue(x)
		}
		return
	}
	m, ok := v.(*OMap)
	if !ok {
		return
	}
	for _, k := range []string{strAny, "not"} {
		noReceiverValue(m.GetOr(k))
	}
	noReceiverCall(m.GetOr("from"))
}

// handPatternError names a key or value no call pattern has in hand card c's
// patterns. v4 files check it at load, so SkipBadCards can leave the card out
// instead of Match failing the language; unknown flows_to keys are left to add.
func handPatternError(c *OMap) string {
	if len(flowsToUnknown(c.GetOr("match"))) > 0 {
		return ""
	}
	unk := unknownPatternKeys(c.GetOr("match"), true)
	for _, k := range []string{"with", "without", "optional", "not_in"} {
		for _, p := range listOf(c.GetOr(k)) {
			unk = append(unk, unknownPatternKeys(p, true)...)
		}
	}
	if len(unk) > 0 {
		return fmt.Sprintf("unknown call pattern keys %v", unk)
	}
	if m, isMap := c.GetOr("match").(*OMap); isMap {
		return badCallValue(m)
	}
	return ""
}
