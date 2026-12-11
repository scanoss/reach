// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"testing"
)

// Reading a property runs its getter: `request.http_range` calls the
// http_range a @property, @cached_property or @reify decorates. Reading a
// plain method or a field calls nothing.
func TestBuilder_PythonPropertyReadCallsGetter(t *testing.T) {
	t.Parallel()

	graph := buildPythonTree(t, map[string]string{
		"pkg/__init__.py": "",
		"pkg/helpers.py": "class reify:\n    def __init__(self, wrapped):\n        self.wrapped = wrapped\n\n" +
			"    def __get__(self, inst, owner):\n        return self.wrapped(inst)\n",
		"pkg/req.py": "import functools\nfrom .helpers import reify\n\n\nclass BaseRequest:\n" +
			"    @reify\n    def http_range(self):\n        return slice(0, 1)\n\n" +
			"    @property\n    def method(self):\n        return 'GET'\n\n" +
			"    @functools.cached_property\n    def headers(self):\n        return {}\n\n" +
			"    def plain(self):\n        return 1\n\n" +
			"    def describe(self):\n        return self.method\n\n\n" +
			"class Request(BaseRequest):\n    def clone(self):\n        return self.http_range\n",
		"pkg/resp.py": "from typing import TYPE_CHECKING\n\nif TYPE_CHECKING:\n    from .req import BaseRequest\n\n\n" +
			"class FileResponse:\n    async def prepare(self, request: 'BaseRequest'):\n" +
			"        rng = request.http_range\n        h = request.headers\n        f = request.plain\n        request.method = 'POST'\n        return rng.start\n",
	}, "")

	callers := func(callee string) []string {
		out := slices.Clone(graph.Callers[callee])
		slices.Sort(out)
		return out
	}
	for callee, want := range map[string][]string{
		"pkg.req.(BaseRequest).http_range": {"pkg.req.(Request).clone", "pkg.resp.(FileResponse).prepare"},
		"pkg.req.(BaseRequest).headers":    {"pkg.resp.(FileResponse).prepare"},
		"pkg.req.(BaseRequest).method":     {"pkg.req.(BaseRequest).describe"},
		"pkg.req.(BaseRequest).plain":      nil,
	} {
		if got := callers(callee); !slices.Equal(got, want) {
			t.Errorf("callers of %s = %v, want %v", callee, got, want)
		}
	}
}
