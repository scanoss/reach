// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"testing"
)

// The body of `if __name__ == "__main__":` runs only when its file is the
// script being run, never when the module is imported. It is its own entry
// point, <main>; the module's <module>, which every importer calls, holds
// only the code that runs on import.
func TestBuilder_PythonMainGuardIsNotImportTime(t *testing.T) {
	t.Parallel()

	graph := buildPythonTree(t, map[string]string{
		"pkg/__init__.py": "",
		"pkg/tool.py": "import os\n\nSEED = os.urandom(1)\n\n\ndef helper():\n    return os.urandom(2)\n\n\n" +
			"if __name__ == \"__main__\":\n    import pkg.lazy\n    helper()\n",
		"pkg/user.py": "import pkg.tool\n\n\ndef use():\n    return pkg.tool.SEED\n",
		"pkg/lazy.py": "import os\nos.urandom(3)\n",
	}, "")

	callers := func(callee string) []string {
		out := slices.Clone(graph.Callers[callee])
		slices.Sort(out)
		return out
	}
	for callee, want := range map[string][]string{
		"pkg.tool.helper":   {"pkg.tool.<main>"},
		"pkg.lazy.<module>": {"pkg.tool.<main>"},
		"pkg.tool.<module>": {"pkg.user.<module>"},
		"pkg.tool.<main>":   nil,
	} {
		if got := callers(callee); !slices.Equal(got, want) {
			t.Errorf("callers of %s = %v, want %v", callee, got, want)
		}
	}
	main, ok := graph.Functions["pkg.tool.<main>"]
	if !ok {
		t.Fatal("the __main__ guard has no <main>")
	}
	if main.EntryKind != RootKindMain {
		t.Errorf("<main> entry kind = %q, want %q", main.EntryKind, RootKindMain)
	}
}
