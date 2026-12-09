// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"path/filepath"
	"strings"

	gf "github.com/scanoss/reach/graphfrag"
)

// A chain frame carries the evidence a reader checks each hop with: the call
// that leaves the frame (its line, its arguments), the card conditions judged
// on that call, and an excerpt of the source around it. The fields mean what
// they mean on the crypto chains (graphfrag ExportChainNode, read caller
// side): a frame's call is the one into the next frame.

// Where the value a ConditionSite reports comes from.
const (
	// SiteConstant: the call passes a constant.
	SiteConstant = "constant"
	// SiteCaller: the call passes a parameter of its function, and a caller
	// passes the value.
	SiteCaller = "caller"
	// SiteAbsent: the call does not pass the argument (the card's if_absent).
	SiteAbsent = "absent"
	// SiteNonconstant: the call passes a value the analysis cannot read (the
	// card's nonconstant).
	SiteNonconstant = "nonconstant"
	// SiteSpread: the call spreads its arguments (*args, ...), so none
	// provably fills the parameter.
	SiteSpread = "spread"
)

// ConditionSite is one reachable call an arg_value condition read: where it
// is, what it passes and the outcome that value gives.
type ConditionSite struct {
	// Component (purl@version) and Function are the caller, File and Line
	// where the call is.
	Component string `json:"component"`
	Function  string `json:"function"`
	File      string `json:"file,omitempty"`
	Line      int    `json:"line,omitempty"`
	// Target is the called function.
	Target string `json:"target"`
	// ArgumentExpression is the argument as written; Value the constant it
	// passes, or a caller passes (Source), empty when there is none.
	ArgumentExpression string  `json:"argument_expression,omitempty"`
	Value              string  `json:"value,omitempty"`
	Source             string  `json:"source"`
	Outcome            Outcome `json:"outcome"`
}

// FrameCondition is a condition judged on a frame's outgoing call: the
// ConditionSite of that call, without its location, which is the frame's.
type FrameCondition struct {
	// Condition is the index of the result in AdvisoryVerdict.Conditions.
	Condition          int     `json:"condition"`
	Kind               string  `json:"kind"`
	Subject            string  `json:"subject"`
	ArgumentExpression string  `json:"argument_expression,omitempty"`
	Value              string  `json:"value,omitempty"`
	Source             string  `json:"source"`
	Outcome            Outcome `json:"outcome"`
}

// renderFrame is one frame of a chain; rest are the frames after it.
func renderFrame(f gf.CallFrame, rest []gf.CallFrame) Frame {
	frame := Frame{Component: f.Component.String(), Function: f.Signature, Name: f.Function.FunctionName,
		File: f.Function.FilePath, Line: f.Function.StartLine}
	if f.EntryResolution != "" && f.EntryResolution != gf.ResolutionExact {
		frame.Resolution = string(f.EntryResolution)
		frame.EntryDeclaredType = f.EntryDeclaredType
	}
	if len(rest) == 0 {
		return frame
	}
	call := rest[0].EntryCall
	if call == nil || call.Line <= 0 {
		// An edge that kept no arguments still has its line.
		frame.CallSiteLine = max(rest[0].EntryLine, 0)
		return frame
	}
	frame.CallSiteLine = call.Line
	frame.Parameters = gf.ExportParameters(call)
	for _, p := range call.Parameters {
		if expr := strings.TrimSpace(p.ArgumentExpression); expr != "" {
			frame.ArgumentExpression, frame.ResolvedValue = expr, strings.TrimSpace(p.ResolvedValue)
			break
		}
	}
	return frame
}

// attachConditions gives each frame the condition sites that are its
// outgoing call: same caller, same line, into the next frame.
func attachConditions(chains []Chain, results []ConditionResult) {
	for c := range chains {
		frames := chains[c].Frames
		for i := 0; i+1 < len(frames); i++ {
			frame, next := &frames[i], frames[i+1]
			if frame.CallSiteLine == 0 {
				continue
			}
			for r, result := range results {
				for _, site := range result.Sites {
					if site.Component == frame.Component && site.Function == frame.Function && site.Line == frame.CallSiteLine && site.Target == next.Function {
						frame.Conditions = append(frame.Conditions, FrameCondition{Condition: r, Kind: result.Kind, Subject: result.Subject,
							ArgumentExpression: site.ArgumentExpression, Value: site.Value, Source: site.Source, Outcome: site.Outcome})
					}
				}
			}
		}
	}
}

// AttachExcerpts gives every frame of the verdicts' chains the source around
// its call site (around the function's first line on the last frame), read
// from dir(component): the directory a frame's File is relative to, or ""
// when that component's source is not here. A frame that gets none says why
// in ExcerptUnavailable. Only files under the directories dir returns are
// read.
func AttachExcerpts(verdicts []AdvisoryVerdict, dir func(component string) string) {
	dirs := map[string]string{}
	var roots []string
	for _, v := range verdicts {
		for _, c := range v.CallChains {
			for _, f := range c.Frames {
				if _, done := dirs[f.Component]; !done {
					d := dir(f.Component)
					dirs[f.Component] = d
					roots = append(roots, d)
				}
			}
		}
	}
	if len(dirs) == 0 {
		return
	}
	src := gf.NewSourceExcerpts(roots, nil)
	for _, v := range verdicts {
		for _, c := range v.CallChains {
			for i := range c.Frames {
				f := &c.Frames[i]
				path := ""
				if d := dirs[f.Component]; d != "" && f.File != "" {
					path = f.File
					if !filepath.IsAbs(path) {
						path = filepath.Join(d, filepath.FromSlash(path))
					}
				}
				focus := f.CallSiteLine
				if focus == 0 {
					focus = f.Line
				}
				f.Excerpt, f.ExcerptUnavailable = src.Excerpt(path, focus)
			}
		}
	}
}
