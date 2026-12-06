// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// frameworksByKey maps each entry point of the graph to its framework, keyed
// by the function's full key, for names several files share (loader).
func frameworksByKey(graph *CallGraph) map[string]string {
	frameworks := make(map[string]string)
	for key, fn := range graph.Functions {
		if fn.EntryKind != "" {
			frameworks[key] = fn.EntryFramework
		}
	}
	return frameworks
}

// Remix calls a route module's loader, action, meta and default export, the
// same exports of app/root, and app/entry.server's default export, only in a
// project whose package.json declares Remix. Next.js file conventions likewise.
func TestEntryFramework_FileConventions(t *testing.T) {
	t.Parallel()
	route := `export const loader = async ({ request }) => { return null; };
export const action = async ({ request }) => { return null; };
export const meta = () => [];
export function helper() { return 1; }
export default function Index() { return null; }
`
	remix := parseInlineNodeProject(t, map[string]string{
		"package.json":              `{"name": "shop", "dependencies": {"@remix-run/node": "2.0.0", "@remix-run/react": "2.0.0"}}`,
		"app/routes/join.tsx":       route,
		"app/root.tsx":              "export const loader = async () => null;\nexport default function App() { return null; }\n",
		"app/entry.server.tsx":      "export default function handleRequest(request) { return null; }\n",
		"app/models/user.server.ts": "export function createUser() { return 1; }\n",
	})
	got := frameworksByKey(remix)
	for _, key := range []string{"app/routes/join.loader", "app/routes/join.action", "app/routes/join.meta", "app/routes/join.Index", "app/root.loader", "app/root.App", "app/entry.server.handleRequest"} {
		if got[key] != "remix" {
			t.Errorf("%s framework = %q, want remix (entries %v)", key, got[key], got)
		}
	}
	for _, key := range []string{"app/routes/join.helper", "app/models/user.server.createUser"} {
		if fw, ok := got[key]; ok {
			t.Errorf("%s is an entry point of %q, want none", key, fw)
		}
	}

	// Without Remix in package.json, app/routes is an ordinary directory.
	plain := parseInlineNodeProject(t, map[string]string{
		"package.json":        `{"name": "shop", "dependencies": {"express": "4.0.0"}}`,
		"app/routes/join.tsx": route,
	})
	if fw, ok := frameworksByKey(plain)["app/routes/join.loader"]; ok {
		t.Errorf("loader is an entry point of %q without Remix", fw)
	}

	next := parseInlineNodeProject(t, map[string]string{
		"package.json":          `{"name": "site", "dependencies": {"next": "15.0.0"}}`,
		"app/api/user/route.ts": "export async function POST(req) { return null; }\nexport function util() { return 1; }\n",
		"app/page.tsx":          "export default function Home() { return null; }\nexport async function generateMetadata() { return {}; }\n",
	})
	checkRoutes(t, frameworksByName(next), map[string]string{"POST": "nextjs", "Home": "nextjs", "generateMetadata": "nextjs"})
	checkNotEntries(t, next, "util")
}
