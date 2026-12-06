// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	gf "github.com/scanoss/reach/graphfrag"
	"github.com/scanoss/reach/vulnreach/affected"
)

// The fixtures are invented: a pyyaml-like library and small applications
// that call it, in the style of graphfrag's example and selector tests.
//
//	yaml.load(stream, Loader=None)   -> FullConstructor.make_python_instance
//	yaml.full_load(stream)           -> yaml.load(stream, FullLoader)
//	yaml.safe_load(stream)           -> yaml.load(stream, SafeLoader)
//	yaml.dump(data)                  -> (nothing)

var (
	yamlKey = ComponentKey{Purl: "pkg:pypi/pyyaml", Version: "5.3.1"}
	appKey  = ComponentKey{Purl: "pkg:generic/project"}
)

const (
	fnLoad     = "yaml.load"
	fnFullLoad = "yaml.full_load"
	fnSafeLoad = "yaml.safe_load"
	fnDump     = "yaml.dump"
	fnMake     = "yaml.constructor.(FullConstructor).make_python_instance"
)

func yamlFn(key, file string, line int) Function {
	return Function{Signature: key, FunctionName: key, FilePath: file, StartLine: line, EndLine: line + 5}
}

// pos is a positional argument written as a constant; keyword is the same
// passed by name.
func pos(index int, value string) gf.Parameter {
	return gf.Parameter{ParameterIndex: index, ArgumentExpression: value, ResolvedValue: value}
}

func keyword(index int, name, value string) gf.Parameter {
	return gf.Parameter{ParameterIndex: index, Keyword: name, ArgumentExpression: value, ResolvedValue: value}
}

// opaque is an argument whose value the analysis cannot read.
func opaque(index int, expr string) gf.Parameter {
	return gf.Parameter{ParameterIndex: index, ArgumentExpression: expr, VariableName: expr}
}

func opaqueKeyword(index int, name, expr string) gf.Parameter {
	p := opaque(index, expr)
	p.Keyword = name
	return p
}

func yamlFragment(version string) Fragment {
	call := func(caller, callee string, line int, params ...gf.Parameter) gf.InternalEdge {
		return gf.InternalEdge{Caller: caller, Callee: callee, Resolution: gf.ResolutionExact, MethodName: callee, Arity: len(params),
			CallSite: line, EntryCall: &gf.CallSite{Line: line, Parameters: params}}
	}
	return Fragment{
		Component: ComponentKey{Purl: yamlKey.Purl, Version: version},
		Functions: []Function{
			yamlFn(fnLoad, "yaml/__init__.py", 70),
			yamlFn(fnFullLoad, "yaml/__init__.py", 100),
			yamlFn(fnSafeLoad, "yaml/__init__.py", 110),
			yamlFn(fnDump, "yaml/__init__.py", 200),
			yamlFn(fnMake, "yaml/constructor.py", 500),
		},
		InternalEdges: []gf.InternalEdge{
			call(fnLoad, fnMake, 75, opaque(0, "node")),
			call(fnFullLoad, fnLoad, 102, opaque(0, "stream"), pos(1, "FullLoader")),
			call(fnSafeLoad, fnLoad, 112, opaque(0, "stream"), pos(1, "yaml.SafeLoader")),
		},
	}
}

// appCall is a call the application makes, from a function of its own.
type appCall struct {
	caller, target string
	line           int
	args           []gf.Parameter
	// resolution is how the call was resolved; exact when empty.
	resolution gf.ResolutionKind
}

func appSites(calls ...appCall) *gf.GraphFragmentExport {
	doc := &gf.GraphFragmentExport{SchemaVersion: gf.SchemaVersion}
	seen := map[string]bool{}
	for _, c := range calls {
		if !seen[c.caller] {
			seen[c.caller] = true
			doc.Functions = append(doc.Functions, gf.GraphFragmentFunction{Key: c.caller, FunctionName: c.caller})
		}
		params := make([]gf.GraphFragmentParameter, len(c.args))
		for i, a := range c.args {
			params[i] = gf.GraphFragmentParameter{ParameterIndex: a.ParameterIndex, Keyword: a.Keyword,
				ArgumentExpression: a.ArgumentExpression, VariableName: a.VariableName, ResolvedValue: a.ResolvedValue}
		}
		resolution := c.resolution
		if resolution == "" {
			resolution = gf.ResolutionExact
		}
		doc.ExternalCalls = append(doc.ExternalCalls, gf.GraphFragmentExternal{
			CallerKey: c.caller, TargetKey: c.target, Resolution: string(resolution),
			MethodName: c.target, Arity: len(c.args), Line: c.line,
			EntryCall: &gf.GraphFragmentCallSite{Line: c.line, Parameters: params},
		})
	}
	return doc
}

// yamlCard is the pyyaml advisory: the flaw is in make_python_instance,
// yaml.load triggers it; it needs the full_load path or an unsafe Loader.
func yamlCard(conditions *Condition) *Card {
	return &Card{
		RuleID: "vuln.GHSA-8q59-q68h-6hv4", Advisory: "GHSA-8q59-q68h-6hv4", Aliases: []string{"CVE-2020-14343"},
		PURL: yamlKey.Purl, Severity: "HIGH",
		Affected:   affected.Affected{Ranges: []affected.Range{{Type: affected.TypeEcosystem, Events: []affected.Event{{Introduced: "0"}, {Fixed: "5.4"}}}}},
		Targets:    []Target{{Function: fnMake, Role: RoleRootCause}, {Function: fnLoad, Role: RoleTrigger}},
		Conditions: conditions,
	}
}

func unsafeLoaderCondition() *Condition {
	idx := 1
	return &Condition{Any: []Condition{
		{CallPresent: fnFullLoad},
		{ArgValue: &ArgValue{Target: fnLoad, Index: &idx, Keyword: "Loader",
			In: []string{"FullLoader", "Loader", "UnsafeLoader"}, IfAbsent: Met, Nonconstant: Undetermined}},
	}}
}
