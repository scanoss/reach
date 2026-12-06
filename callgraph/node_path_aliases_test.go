// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"testing"
)

// TypeScript path aliases (tsconfig compilerOptions.paths, with baseUrl) name
// files of the project: `import { Analytics } from "@/components/analytics"`
// must link to the declaration the way "./components/analytics" does. The
// tsconfig may use comments and trailing commas, and may inherit paths
// through extends.
func TestNodePathAliases(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		config map[string]string
		page   string
	}{
		"at alias": {
			config: map[string]string{"tsconfig.json": `{
  // Next.js default
  "compilerOptions": {
    "baseUrl": ".",
    "paths": { "@/*": ["./*"], },
  },
}`},
			page: `import { Analytics, track } from "@/components/analytics"`,
		},
		"tilde alias without baseUrl": {
			config: map[string]string{"tsconfig.json": `{"compilerOptions": {"paths": {"~/*": ["./components/*"]}}}`},
			page:   `import { Analytics, track } from "~/analytics"`,
		},
		"inherited through extends": {
			config: map[string]string{
				"tsconfig.base.json": `{"compilerOptions": {"baseUrl": ".", "paths": {"#lib/*": ["components/*"]}}}`,
				"tsconfig.json":      `{"extends": "./tsconfig.base.json", "compilerOptions": {"strict": true}}`,
			},
			page: `import { Analytics, track } from "#lib/analytics"`,
		},
		"jsconfig baseUrl import": {
			config: map[string]string{"jsconfig.json": `{"compilerOptions": {"baseUrl": "."}}`},
			page:   `import { Analytics, track } from "components/analytics"`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			files := map[string]string{
				"package.json":             `{"name": "site", "dependencies": {"next": "15.0.0"}}`,
				"components/analytics.tsx": "export function Analytics() { return null; }\nexport function track(e) { return e; }\n",
				"app/page.tsx": tc.page + `

export default function Home() {
  track("x");
  return <Analytics />;
}
`,
			}
			for path, src := range tc.config {
				files[path] = src
			}
			graph := parseInlineNodeProject(t, files)
			for _, callee := range []string{"components/analytics.track", "components/analytics.Analytics"} {
				if !slices.Contains(graph.Callers[callee], "app/page.Home") {
					t.Errorf("Callers[%s] = %v, want app/page.Home", callee, graph.Callers[callee])
				}
			}
		})
	}
}

// An alias whose target file does not exist links to nothing, even when a
// file of that name exists elsewhere in the tree.
func TestNodePathAliases_MissingTargetLinksNothing(t *testing.T) {
	t.Parallel()
	graph := parseInlineNodeProject(t, map[string]string{
		"package.json":   `{"name": "site", "dependencies": {"next": "15.0.0"}}`,
		"tsconfig.json":  `{"compilerOptions": {"paths": {"@/*": ["./src/*"]}}}`,
		"lib/missing.ts": "export function gone() { return 1; }\n",
		"app/page.tsx":   "import { gone } from \"@/missing\"\n\nexport default function Home() { gone(); return null; }\n",
	})
	if callers := graph.Callers["lib/missing.gone"]; slices.Contains(callers, "app/page.Home") {
		t.Errorf("@/missing linked to lib/missing.ts: %v", callers)
	}
}
