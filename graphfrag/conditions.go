// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package graphfrag

// GraphFragmentGoGuards are the conditions stretches of one Go function run
// under, in source order (callgraph.GoGuard).
type GraphFragmentGoGuards struct {
	// Function indexes functions.
	Function int                    `json:"function"`
	Guards   []GraphFragmentGoGuard `json:"guards"`
}

// GraphFragmentGoGuard is one condition and the stretch of source that runs
// under it. Kind is if, else, case, default or after_exit: the code after an
// if one of whose branches leaves the block. Columns are 1-based, end
// exclusive.
type GraphFragmentGoGuard struct {
	Kind       string `json:"kind"`
	Expression string `json:"expression,omitempty"`
	Subject    string `json:"subject,omitempty"`
	Negated    bool   `json:"negated,omitempty"`
	Line       int    `json:"line"`
	StartLine  int    `json:"start_line"`
	StartCol   int    `json:"start_col"`
	EndLine    int    `json:"end_line"`
	EndCol     int    `json:"end_col"`
}

// ExportCondition is one condition, as the source writes it, that a call of a
// chain runs under. It is evidence for a reader, never a verdict: whether the
// condition is met depends on the program's input and configuration.
type ExportCondition struct {
	// Kind is `if`, `else`, `case`, `default` or `after_exit` (the call comes
	// after an if one of whose branches leaves the block, so it runs only on
	// the other outcome).
	Kind string `json:"kind"`
	// Expression is the condition as written, on one line and bounded in
	// length. Empty for a default clause.
	Expression string `json:"expression,omitempty"`
	// Subject is what the switch of a case or default switches on. Empty for
	// a switch with no tag.
	Subject string `json:"subject,omitempty"`
	// Negated is true when the call runs if Expression is false.
	Negated bool `json:"negated,omitempty"`
	// Line is the condition's line in the frame's file.
	Line int `json:"line"`
}

// Guard kinds ConditionsAt tells apart when a call has no column.
const (
	guardIf   = "if"
	guardElse = "else"
	guardExit = "after_exit"
)

// ConditionsAt returns the conditions a call that starts at line and col runs
// under, outermost first: empty when there is none, nil when line is unknown.
// With no column (col 0), a line a stretch shares with other code is read as
// gofmt writes it: a call on an if's header or closing line is not in its
// body, and one on a case's line is in the clause.
func ConditionsAt(guards []GraphFragmentGoGuard, line, col int) []ExportCondition {
	if line <= 0 {
		return nil
	}
	out := []ExportCondition{}
	for i := range guards {
		g := &guards[i]
		if !g.covers(line, col) {
			continue
		}
		out = append(out, ExportCondition{Kind: g.Kind, Expression: g.Expression, Subject: g.Subject, Negated: g.Negated, Line: g.Line})
	}
	return out
}

func (g *GraphFragmentGoGuard) covers(line, col int) bool {
	switch {
	case line < g.StartLine || line > g.EndLine:
		return false
	case col > 0:
		return (line > g.StartLine || col >= g.StartCol) && (line < g.EndLine || col < g.EndCol)
	case g.Kind == guardIf || g.Kind == guardElse:
		return line > g.StartLine && line < g.EndLine
	case g.Kind == guardExit:
		return line > g.StartLine
	}
	return true
}

// goGuardsByFunction keys the guards of a fragment by function. Nil when the
// producer recorded none, so a reader can tell that from a function with no
// condition.
func goGuardsByFunction(e *GraphFragmentExport, functionKeys []string, in internTable) map[string][]GraphFragmentGoGuard {
	if !e.ScanMetadata.GoGuards {
		return nil
	}
	out := make(map[string][]GraphFragmentGoGuard, len(e.GoGuards))
	for i := range e.GoGuards {
		entry := &e.GoGuards[i]
		key := functionKeyAt(functionKeys, entry.Function)
		if key == "" {
			continue
		}
		for j := range entry.Guards {
			g := &entry.Guards[j]
			g.Kind, g.Expression, g.Subject = in.get(g.Kind), in.get(g.Expression), in.get(g.Subject)
		}
		out[key] = append(out[key], entry.Guards...)
	}
	return out
}

// frameGuards are the guards of a frame's function: nil when its fragment
// recorded none, empty when the function has no condition.
func frameGuards(frag *Fragment, function string) []GraphFragmentGoGuard {
	if frag.GoGuards == nil {
		return nil
	}
	if guards := frag.GoGuards[function]; guards != nil {
		return guards
	}
	return []GraphFragmentGoGuard{}
}

// stampChainConditions gives each frame the conditions its call to the next
// frame runs under, and the last one those of the crypto call.
func stampChainConditions(nodes []ExportChainNode, fc *FindingChain) {
	for i := range nodes {
		if fc.Frames[i].guards == nil {
			continue
		}
		line, col := 0, 0
		switch {
		case i+1 < len(nodes):
			line, col = fc.Frames[i+1].EntryLine, fc.Frames[i+1].entryCol
		case fc.CryptoOp != nil && fc.CryptoOp.CryptoCall != nil && fc.CryptoOp.CryptoCall.Line > 0:
			line = fc.CryptoOp.CryptoCall.Line
		case fc.CryptoOp != nil:
			line = fc.CryptoOp.StartLine
		}
		nodes[i].Conditions = ConditionsAt(fc.Frames[i].guards, line, col)
	}
}
