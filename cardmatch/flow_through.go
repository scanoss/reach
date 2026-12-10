// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"embed"
	"fmt"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

//go:embed flows/*.yaml
var flowTables embed.FS

// flowThrough is one language's table of the library calls a cross-file flow
// passes through (flows/<language>.yaml).
type flowThrough struct {
	Returns  []throughEntry `yaml:"returns"`
	Stores   []throughEntry `yaml:"stores"`
	Builtins []string       `yaml:"builtins"`

	calls    map[string][]string // call -> args
	methods  map[string][]string // method -> args
	stores   map[string][]string // method -> args
	builtins map[string]bool
}

// throughEntry names a call (module.function) or a method of any receiver,
// and the arguments whose value it carries: positions, or "all".
type throughEntry struct {
	Call   string   `yaml:"call"`
	Method string   `yaml:"method"`
	Args   []string `yaml:"args"`
}

var (
	flowThroughOnce sync.Once
	flowThroughErr  error
	flowThroughPy   *flowThrough
	flowThroughJS   *flowThrough
)

// pythonFlowThrough is the Python table; it panics on a malformed embedded
// file, which the package tests load.
func pythonFlowThrough() *flowThrough {
	loadFlowThroughs()
	if flowThroughErr != nil {
		panic(flowThroughErr)
	}
	return flowThroughPy
}

// javascriptFlowThrough is the JavaScript and TypeScript table.
func javascriptFlowThrough() *flowThrough {
	loadFlowThroughs()
	if flowThroughErr != nil {
		panic(flowThroughErr)
	}
	return flowThroughJS
}

func loadFlowThroughs() {
	flowThroughOnce.Do(func() {
		if flowThroughPy, flowThroughErr = loadFlowThrough("flows/python.yaml"); flowThroughErr == nil {
			flowThroughJS, flowThroughErr = loadFlowThrough("flows/javascript.yaml")
		}
	})
}

func loadFlowThrough(path string) (*flowThrough, error) {
	raw, err := flowTables.ReadFile(path)
	if err != nil {
		return nil, err
	}
	t := &flowThrough{}
	if err := yaml.Unmarshal(raw, t); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	t.calls, t.methods, t.stores, t.builtins = map[string][]string{}, map[string][]string{}, map[string][]string{}, map[string]bool{}
	for _, e := range t.Returns {
		switch {
		case e.Call != "" && e.Method == "":
			t.calls[e.Call] = e.Args
		case e.Method != "" && e.Call == "":
			t.methods[e.Method] = e.Args
		default:
			return nil, fmt.Errorf("%s: a returns entry names one call or one method: %+v", path, e)
		}
	}
	for _, e := range t.Stores {
		if e.Method == "" || e.Call != "" {
			return nil, fmt.Errorf("%s: a stores entry names one method: %+v", path, e)
		}
		t.stores[e.Method] = e.Args
	}
	for _, b := range t.Builtins {
		t.builtins[b] = true
	}
	return t, nil
}

// returnsArgs are the arguments of site s whose value its result carries.
func (t *flowThrough) returnsArgs(s *Site) []*Param {
	if s.Kind == "internal" {
		return nil
	}
	args, ok := t.calls[s.Class+"."+s.Method]
	if !ok {
		// A global the graph keys by the calling module (JSON.parse).
		args, ok = t.calls[strings.TrimPrefix(s.Raw, "new ")]
	}
	if !ok {
		args, ok = t.methods[s.Method]
	}
	if !ok {
		return nil
	}
	return pickArgs(s, args)
}

// storesArgs are the arguments site s stores in its receiver.
func (t *flowThrough) storesArgs(s *Site) []*Param {
	if s.Kind == "internal" {
		return nil
	}
	if args, ok := t.stores[s.Method]; ok {
		return pickArgs(s, args)
	}
	return nil
}

func pickArgs(s *Site, args []string) []*Param {
	var out []*Param
	for _, a := range args {
		if a == "all" {
			for _, i := range s.ParamIdx {
				out = append(out, s.Params[i])
			}
			continue
		}
		var i int
		if _, err := fmt.Sscan(a, &i); err == nil && s.Params[i] != nil {
			out = append(out, s.Params[i])
		}
	}
	return out
}
