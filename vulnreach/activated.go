// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"fmt"
	"sync"

	"github.com/scanoss/reach/callgraph/entrypoints"
	gf "github.com/scanoss/reach/graphfrag"
)

// catalogActivatedEntries are the entry-point catalog's dependency entries
// (entrypoints.DependencyEntry): code of a dependency that a framework calls
// once the application starts it, as a request filter an auto-configuration
// registers. Without them an advisory whose flaw only the framework's own
// runtime reaches reads unreachable although every request runs it. The
// catalog is validated by its package's tests, so a failure to load is a
// build defect.
var catalogActivatedEntries = sync.OnceValue(func() []gf.ActivatedEntry {
	catalog, err := entrypoints.LoadEmbedded()
	if err != nil {
		panic(fmt.Sprintf("vulnreach: embedded entry-point catalog: %v", err))
	}
	var out []gf.ActivatedEntry
	for _, e := range catalog.DependencyEntries() {
		out = append(out, gf.ActivatedEntry{Functions: e.Functions, WhenCalled: e.WhenCalled, WhenPresent: e.WhenPresent})
	}
	return out
})
