// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	sitter "github.com/smacker/go-tree-sitter"
)

// Kinds of GoGuard.
const (
	// GoGuardIf is the body of an if: its condition holds there.
	GoGuardIf = "if"
	// GoGuardElse is the else of an if: the condition does not hold there.
	GoGuardElse = "else"
	// GoGuardCase is a case clause of a switch or type switch.
	GoGuardCase = "case"
	// GoGuardDefault is the default clause of a switch or type switch.
	GoGuardDefault = "default"
	// GoGuardExit is the code after an if one of whose branches leaves the
	// block (return, panic, break, ...): it runs only on the other outcome.
	GoGuardExit = "after_exit"
)

// goGuardMaxRunes bounds the text a guard carries.
const goGuardMaxRunes = 240

// GoGuard is a condition a stretch of a Go function runs under. It says what
// the source writes, never whether the condition is met.
type GoGuard struct {
	// Function is the key of the function that holds the guard, as GoBlock's.
	Function string
	// Kind is one of the GoGuard* kinds.
	Kind string
	// Expression is the condition as written, on one line and cut at
	// goGuardMaxRunes runes; an if's initializer comes first (`v, ok := m[k];
	// ok`). For a case it is the clause's expressions or types, and empty for
	// a default.
	Expression string
	// Subject is what a switch switches on, as written; empty for an if and a
	// switch with no tag.
	Subject string
	// Negated tells that the stretch runs when Expression is false.
	Negated bool
	// Line is the line the condition starts on.
	Line int
	// StartLine, StartCol, EndLine and EndCol locate the stretch (columns
	// 1-based, end exclusive).
	StartLine, StartCol, EndLine, EndCol int
}

// goErrorCheck matches a test that the previous step failed. The code after
// `if err != nil { return err }` runs on every normal path, so that exit says
// nothing about when a call happens.
var goErrorCheck = regexp.MustCompile(`(^|; )\w*[eE]rr(or)? != nil$`)

// goGuardsAt reads the guards node opens: an if's branches and what follows
// it, or the clauses of a switch. The branches of an else-if are read at the
// else-if itself.
func goGuardsAt(node *sitter.Node, src []byte) []GoGuard {
	switch node.Type() {
	case "if_statement":
		return goIfGuards(node, src)
	case "expression_switch_statement", "type_switch_statement":
		return goSwitchGuards(node, src)
	}
	return nil
}

func goIfGuards(node *sitter.Node, src []byte) []GoGuard {
	condition, body := node.ChildByFieldName("condition"), node.ChildByFieldName("consequence")
	if condition == nil || body == nil {
		return nil
	}
	base := goIfCondition(node, src)
	out := []GoGuard{base.over(GoGuardIf, false, body.StartPoint(), body.EndPoint())}
	if alternative := node.ChildByFieldName("alternative"); alternative != nil {
		out = append(out, base.over(GoGuardElse, true, alternative.StartPoint(), alternative.EndPoint()))
	}
	return append(out, goExitGuards(node, src)...)
}

// goExitGuards is what holds after the if chain node starts, up to the end of
// the block it stands in. Each branch that leaves the block rules its own
// condition out for the rest, as long as every branch before it left too; a
// lone if whose else leaves keeps its condition.
func goExitGuards(node *sitter.Node, src []byte) []GoGuard {
	parent := node.Parent()
	if parent == nil {
		return nil
	}
	block, ok := goBlockAt(parent)
	if !ok {
		return nil
	}
	from := node.EndPoint()
	to := sitter.Point{Row: uint32(block.EndLine - 1), Column: uint32(block.EndCol - 1)}
	if from.Row > to.Row || (from.Row == to.Row && from.Column >= to.Column) {
		return nil
	}
	var out []GoGuard
	for branch := node; branch != nil && branch.Type() == "if_statement"; branch = branch.ChildByFieldName("alternative") {
		body := branch.ChildByFieldName("consequence")
		if body == nil {
			break
		}
		base := goIfCondition(branch, src)
		if !goLeaves(body, src) {
			if other := branch.ChildByFieldName("alternative"); branch == node && other != nil && other.Type() == goNodeBlock && goLeaves(other, src) {
				out = append(out, base.over(GoGuardExit, false, from, to))
			}
			break
		}
		if !goErrorCheck.MatchString(base.Expression) {
			out = append(out, base.over(GoGuardExit, true, from, to))
		}
	}
	return out
}

func goIfCondition(node *sitter.Node, src []byte) GoGuard {
	condition := node.ChildByFieldName("condition")
	if condition == nil {
		return GoGuard{}
	}
	text := condition.Content(src)
	if init := node.ChildByFieldName("initializer"); init != nil {
		text = init.Content(src) + "; " + text
	}
	return GoGuard{Expression: goGuardText(text), Line: int(condition.StartPoint().Row) + 1}
}

func goSwitchGuards(node *sitter.Node, src []byte) []GoGuard {
	subject := ""
	if value := node.ChildByFieldName("value"); value != nil {
		subject = value.Content(src)
		if node.Type() == "type_switch_statement" {
			subject += ".(type)"
		}
	}
	subject = goGuardText(subject)
	var out []GoGuard
	for i := 0; i < int(node.NamedChildCount()); i++ {
		clause := node.NamedChild(i)
		block, ok := goBlockAt(clause)
		if !ok {
			continue
		}
		guard := GoGuard{
			Kind: GoGuardDefault, Subject: subject, Line: block.StartLine,
			StartLine: block.StartLine, StartCol: block.StartCol, EndLine: block.EndLine, EndCol: block.EndCol,
		}
		for j := 0; j < int(clause.ChildCount()); j++ {
			child := clause.Child(j)
			if child.Type() != ":" {
				continue
			}
			// The clause's own expressions are evaluated before it is chosen.
			guard.StartLine, guard.StartCol = int(child.EndPoint().Row)+1, int(child.EndPoint().Column)+1
			if clause.Type() != "default_case" {
				guard.Kind = GoGuardCase
				header := strings.TrimSpace(string(src[clause.StartByte():child.StartByte()]))
				guard.Expression = goGuardText(strings.TrimPrefix(header, "case"))
			}
			break
		}
		out = append(out, guard)
	}
	return out
}

func (g GoGuard) over(kind string, negated bool, from, to sitter.Point) GoGuard {
	g.Kind, g.Negated = kind, negated
	g.StartLine, g.StartCol = int(from.Row)+1, int(from.Column)+1
	g.EndLine, g.EndCol = int(to.Row)+1, int(to.Column)+1
	return g
}

// goLeaves reports whether a block always ends by leaving the block around
// it: its last statement returns, jumps, or calls a function that does not
// come back.
func goLeaves(block *sitter.Node, src []byte) bool {
	for i := int(block.NamedChildCount()) - 1; i >= 0; i-- {
		last := block.NamedChild(i)
		switch last.Type() {
		case "comment":
			continue
		case "return_statement", "break_statement", "continue_statement", "goto_statement":
			return true
		case goNodeBlock:
			return goLeaves(last, src)
		case "call_expression", "expression_statement":
			callee, _, _ := strings.Cut(last.Content(src), "(")
			return slices.Contains([]string{"panic", "os.Exit", "log.Fatal", "log.Fatalf", "log.Fatalln", "runtime.Goexit"}, strings.TrimSpace(callee))
		default:
			return false
		}
	}
	return false
}

// rekeyGoGuardVariants gives the guards of a build-tagged variant the key its
// declaration got when another file already held the plain one: a parsed file
// knows only the plain key.
func rekeyGoGuardVariants(graph *CallGraph) {
	copied := map[string]bool{}
	for key, fn := range graph.Functions {
		guards := graph.GoGuards[fn.FilePath]
		if fn.variantOf == "" || len(guards) == 0 {
			continue
		}
		if !copied[fn.FilePath] {
			// The slice belongs to the file's analysis, which a later build may reuse.
			guards = slices.Clone(guards)
			graph.GoGuards[fn.FilePath], copied[fn.FilePath] = guards, true
		}
		for i := range guards {
			if guards[i].Function == fn.variantOf && fn.StartLine <= guards[i].StartLine && guards[i].EndLine <= fn.EndLine {
				guards[i].Function = key
			}
		}
	}
}

// goGuardText puts source text on one line and bounds its length.
func goGuardText(text string) string {
	text = strings.Join(strings.Fields(text), " ")
	if utf8.RuneCountInString(text) <= goGuardMaxRunes {
		return text
	}
	return string([]rune(text)[:goGuardMaxRunes-1]) + "…"
}
