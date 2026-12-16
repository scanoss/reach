// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

type parserConfig struct {
	includeTests     bool
	flowReturns      bool
	argumentLiterals bool
}

// ParserOption customizes parser behavior for call graph construction.
type ParserOption func(*parserConfig)

func newParserConfig(opts []ParserOption) parserConfig {
	cfg := parserConfig{}
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// WithIncludeTests controls whether parser implementations include test files and directories.
func WithIncludeTests(include bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.includeTests = include
	}
}

// WithFlowReturns makes the Python and Node parsers add to argument and return
// sources the nodes a value-flow walk follows (flow_sources.go). Off by default.
func WithFlowReturns(on bool) ParserOption {
	return func(cfg *parserConfig) {
		cfg.flowReturns = on
	}
}
