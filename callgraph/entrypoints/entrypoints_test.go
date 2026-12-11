// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package entrypoints

import (
	"strings"
	"testing"
	"testing/fstest"
)

const expressYAML = `schema_version: "1"
language: node
framework:
  name: express
entries:
  - shape: registration_call
    from: [express]
    names: [get, use]
    root_kind: framework_entry
`

// TestLoadEmbedded: the catalog built into the binary loads, and matching
// goes through the package, never the bare name.
func TestLoadEmbedded(t *testing.T) {
	t.Parallel()
	catalog, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	for _, tc := range []struct {
		language string
		shape    Shape
		pkg      string
		typeName string
		name     string
		want     bool
	}{
		{"java", ShapeDecorator, "org.springframework.web.bind.annotation", "", "GetMapping", true},
		{"java", ShapeDecorator, "com.acme.web", "", "GetMapping", false},
		{"java", ShapeSupertype, "jakarta.servlet.http", "HttpServlet", "doPost", true},
		{"java", ShapeSupertype, "com.acme.http", "HttpServlet", "doPost", false},
		{"java", ShapeManagedType, "org.springframework.stereotype", "", "Component", true},
		{"java", ShapeManagedType, "com.acme.stereotype", "", "Component", false},
		{"java", ShapeManagedType, "jakarta.enterprise.context", "", "ApplicationScoped", true},
		{"java", ShapeManagedType, "javax.ejb", "", "Singleton", true},
		{"java", ShapeManagedType, "jakarta.inject", "", "Singleton", true},
		{"java", ShapeManagedType, "io.micronaut.context.annotation", "", "Prototype", true},
		{"java", ShapeManagedType, "org.springframework.web.bind.annotation", "", "GetMapping", false},
		{"java", ShapeDecorator, "javax.inject", "", "Inject", true},
		{"java", ShapeDecorator, "org.springframework.beans.factory.annotation", "", "Autowired", true},
		{"node", ShapeRegistrationCall, "express", "", "get", true},
		{"node", ShapeRegistrationCall, "memo-store", "", "get", false},
		{"node", ShapeDecorator, "@nestjs/common", "", "Post", true},
		{"python", ShapeDecorator, "click", "", "command", true},
		{"python", ShapeDecorator, "flask.Flask", "", "route", true},
		{"python", ShapeDecorator, "shop.registry", "", "command", false},
		{"python", ShapeSupertype, "django.views.generic", "ListView", "get", true},
		{"go", ShapeRegistrationCall, "net/http", "", "HandleFunc", true},
		{"go", ShapeRegistrationCall, "github.com/go-chi/chi/v5", "", "Get", true},
		{"go", ShapeRegistrationCall, "example.com/cache", "", "Get", false},
		{"go", ShapeSupertype, "example.com/shop/gen/keys", "UnimplementedKeysServer", "Rotate", true},
		{"go", ShapeSupertype, "", "UnimplementedKeysServer", "Rotate", false},
		{"go", ShapeServerRegistration, "example.com/shop/gen/keys", "", "RegisterKeysServer", true},
		{"go", ShapeServerRegistration, "example.com/shop/gen/keys", "", "RegisterKeysHandlerServer", true},
		{"go", ShapeServerRegistration, "example.com/shop/gen/keys", "", "RegisterKeysClient", false},
		{"go", ShapeServerRegistration, "example.com/shop/gen/keys", "", "ServeKeysServer", false},
		{"go", ShapeServerRegistration, "", "", "RegisterKeysServer", false},
		{"rust", ShapeDecorator, "actix_web", "", "get", true},
		{"rust", ShapeDecorator, "rocket", "", "get", true},
		{"rust", ShapeDecorator, "my_macros", "", "get", false},
		{"rust", ShapeDecorator, "tonic::codegen", "", "async_trait", true},
		{"rust", ShapeDecorator, "async_trait", "", "async_trait", false},
		{"rust", ShapeRegistrationCall, "axum::routing", "", "get", true},
		{"rust", ShapeRegistrationCall, "axum_extra", "", "get", false},
		{"rust", ShapeRegistrationCall, "actix_web::web", "", "to", true},
		{"rust", ShapeRegistrationCall, "warp::filters::path", "", "and_then", true},
		{"rust", ShapeRegistrationCall, "futures::future", "", "and_then", false},
		{"rust", ShapeRegistrationCall, "lambda_runtime", "", "service_fn", true},
		{"rust", ShapeRegistrationCall, "tower", "", "service_fn", false},
		{"csharp", ShapeSupertype, "Microsoft.AspNetCore.Mvc", "ControllerBase", "Create", true},
		{"csharp", ShapeSupertype, "Shop.Web", "ControllerBase", "Create", false},
		{"csharp", ShapeSupertype, "Microsoft.Extensions.Hosting", "BackgroundService", "ExecuteAsync", true},
		{"csharp", ShapeSupertype, "Microsoft.Extensions.Hosting", "BackgroundService", "Rotate", false},
		{"csharp", ShapeDecorator, "Microsoft.AspNetCore.Mvc", "", "HttpGet", true},
		{"csharp", ShapeDecorator, "Acme.Fake", "", "HttpGet", false},
		{"csharp", ShapeRegistrationCall, "Microsoft.AspNetCore.Builder", "", "MapGet", true},
		{"csharp", ShapeRegistrationCall, "Shop.Jobs", "", "MapGet", false},
		{"python", ShapeSupertype, "graphene", "ObjectType", "resolve_rooms", true},
		{"python", ShapeSupertype, "graphene", "ObjectType", "rooms", false},
		{"python", ShapeSupertype, "django.forms", "Form", "clean_email", true},
		{"python", ShapeSupertype, "django.forms", "Form", "cleanup", false},
		{"python", ShapeSupertype, "django.core.management.base", "BaseCommand", "handle", true},
		{"python", ShapeDecorator, "django.template.Library", "", "filter", true},
		{"python", ShapeRegistrationCall, "aiohttp.web.Application.router", "", "add_get", true},
		{"python", ShapeDecorator, "pydantic", "", "field_validator", true},
		{"python", ShapeDecorator, "sqlalchemy.event", "", "listens_for", true},
	} {
		if _, got := catalog.Match(tc.language, tc.shape, tc.pkg, tc.typeName, tc.name); got != tc.want {
			t.Errorf("Match(%s, %s, %q, %q, %q) = %v, want %v", tc.language, tc.shape, tc.pkg, tc.typeName, tc.name, got, tc.want)
		}
	}
}

// TestCatalog_MatchAnyReceiver: only an entry that says receiver: any
// matches a call whose receiver has no known origin.
func TestCatalog_MatchAnyReceiver(t *testing.T) {
	t.Parallel()
	catalog, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"add_get": true, "add_route": true, "get": false, "add_api_route": false} {
		if _, got := catalog.MatchAnyReceiver("python", ShapeRegistrationCall, name); got != want {
			t.Errorf("MatchAnyReceiver(%q) = %v, want %v", name, got, want)
		}
	}
}

// TestLoad_RejectsMalformedFiles: a file that the parsers would read
// differently from what it says, or not at all, fails to load.
func TestLoad_RejectsMalformedFiles(t *testing.T) {
	t.Parallel()
	header := "schema_version: \"1\"\nlanguage: node\nframework:\n  name: x\nentries:\n"
	for name, tc := range map[string]struct{ yaml, want string }{
		"yaml syntax":       {header + "  - shape: [\n", "yaml"},
		"schema version":    {strings.Replace(expressYAML, `"1"`, `"2"`, 1), "schema_version"},
		"unknown language":  {strings.Replace(expressYAML, "language: node", "language: cobol", 1), "unsupported language"},
		"no framework name": {strings.Replace(expressYAML, "name: express", "name: \"\"", 1), "framework.name"},
		"no entries":        {"schema_version: \"1\"\nlanguage: node\nframework:\n  name: x\n", "entries"},
		"unknown field":     {strings.Replace(expressYAML, "root_kind:", "method: get\n    root_kind:", 1), "method"},
		"shape for language": {
			header + "  - shape: handler_field\n    from: [x]\n    types: [T]\n    names: [Run]\n    root_kind: framework_entry\n",
			"not recognized for node",
		},
		"no from":       {strings.Replace(expressYAML, "    from: [express]\n", "", 1), "from"},
		"no names":      {strings.Replace(expressYAML, "    names: [get, use]\n", "", 1), "names"},
		"bad root kind": {strings.Replace(expressYAML, "framework_entry", "route", 1), "root_kind"},
		"bad path":      {strings.Replace(expressYAML, "root_kind:", "path: sometimes\n    root_kind:", 1), "path must be"},
		"field of other shape": {
			header + "  - shape: decorator\n    from: [x]\n    names: [Get]\n    path: required\n    root_kind: framework_entry\n",
			"not read by shape",
		},
		"pattern outside server registration": {strings.Replace(expressYAML, "names: [get, use]", `names: ["get*"]`, 1), "is a pattern"},
		"bare wildcard registration": {
			"schema_version: \"1\"\nlanguage: go\nframework:\n  name: x\nentries:\n  - shape: server_registration\n    from: [\"*\"]\n    names: [\"*\"]\n    root_kind: framework_entry\n",
			"keep a prefix",
		},
		"wildcard outside supertype": {strings.Replace(expressYAML, "names: [get, use]", `names: ["*"]`, 1), "only valid"},
		"directory on a go supertype": {
			"schema_version: \"1\"\nlanguage: go\nframework:\n  name: x\nentries:\n  - shape: supertype\n    from: [x]\n    names: [Run]\n    directory: migrations\n    root_kind: framework_entry\n",
			"directory",
		},
		"empty value":  {strings.Replace(expressYAML, "names: [get, use]", `names: [get, ""]`, 1), "empty value"},
		"bad receiver": {strings.Replace(expressYAML, "root_kind:", "receiver: some\n    root_kind:", 1), "receiver must be"},
		"receiver on a decorator": {
			header + "  - shape: decorator\n    from: [x]\n    names: [Get]\n    receiver: any\n    root_kind: framework_entry\n",
			"not read by shape",
		},
		"managed type outside java": {
			header + "  - shape: managed_type\n    from: [x]\n    names: [Component]\n    root_kind: framework_entry\n",
			"not recognized for node",
		},
		"types on a managed type": {
			"schema_version: \"1\"\nlanguage: java\nframework:\n  name: x\nentries:\n  - shape: managed_type\n    from: [x]\n    types: [Bean]\n    names: [Component]\n    root_kind: framework_entry\n",
			"not read by shape",
		},
		"supertype pattern without prefix": {
			"schema_version: \"1\"\nlanguage: python\nframework:\n  name: x\nentries:\n  - shape: supertype\n    from: [x]\n    names: [\"*_x\"]\n    root_kind: framework_entry\n",
			"keep a prefix",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Load("node/x.yaml", []byte(tc.yaml))
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("Load error = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}

// TestLoadFS_DetectsConflicts: every name has one owner file, and a file's
// language is its directory.
func TestLoadFS_DetectsConflicts(t *testing.T) {
	t.Parallel()
	koaClaimingExpress := strings.Replace(expressYAML, "name: express", "name: koa", 1)
	for name, tc := range map[string]struct {
		files fstest.MapFS
		want  []string
	}{
		"same name from same package": {
			files: fstest.MapFS{"node/express.yaml": {Data: []byte(expressYAML)}, "node/koa.yaml": {Data: []byte(koaClaimingExpress)}},
			want:  []string{"node/express.yaml", "node/koa.yaml", `"get"`},
		},
		"same framework twice": {
			files: fstest.MapFS{"node/express.yaml": {Data: []byte(expressYAML)}, "node/express-4.yaml": {Data: []byte(strings.Replace(expressYAML, "[express]", "[express4]", 1))}},
			want:  []string{"node/express.yaml", "node/express-4.yaml", "node/express"},
		},
		"language is not the directory": {
			files: fstest.MapFS{"python/express.yaml": {Data: []byte(expressYAML)}},
			want:  []string{"does not match its directory"},
		},
		"same entry ID twice": {
			files: fstest.MapFS{"node/express.yaml": {Data: []byte(expressYAML + `  - shape: registration_call
    from: [express-extra]
    names: [get]
    root_kind: framework_entry
`)}},
			want: []string{`"node/express:registration_call:get"`},
		},
		"malformed file": {
			files: fstest.MapFS{"node/express.yaml": {Data: []byte("schema_version: [")}},
			want:  []string{"node/express.yaml"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := LoadFS(tc.files)
			if err == nil {
				t.Fatal("LoadFS succeeded, want an error")
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("LoadFS error = %v, want it to mention %q", err, want)
				}
			}
		})
	}

	// The same method name from two packages is two claims, not a conflict.
	koa := strings.NewReplacer("name: express", "name: koa", "[express]", "[koa]").Replace(expressYAML)
	catalog, err := LoadFS(fstest.MapFS{"node/express.yaml": {Data: []byte(expressYAML)}, "node/koa.yaml": {Data: []byte(koa)}})
	if err != nil {
		t.Fatalf("LoadFS: %v", err)
	}
	if entry, ok := catalog.Match("node", ShapeRegistrationCall, "koa", "", "get"); !ok || entry.Framework != "koa" || entry.Path != PathRequired {
		t.Errorf("Match(koa get) = %+v, %v; want the koa entry with the default path rule", entry, ok)
	}
}

// TestLoadEmbedded_EntryIDs: every entry carries an ID an export can quote,
// and two entries that differ only by directory keep distinct IDs.
func TestLoadEmbedded_EntryIDs(t *testing.T) {
	t.Parallel()
	catalog, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	if entry, ok := catalog.Match("java", ShapeDecorator, "org.springframework.web.bind.annotation", "", "GetMapping"); !ok || entry.ID != "java/spring:decorator:RequestMapping" {
		t.Errorf("GetMapping entry ID = %q, want java/spring:decorator:RequestMapping", entry.ID)
	}
	ids := map[string]bool{}
	for _, entry := range catalog.Entries("node", ShapeFileConvention) {
		if entry.ID == "" || ids[entry.ID] {
			t.Errorf("file_convention entry ID %q is empty or repeated", entry.ID)
		}
		ids[entry.ID] = true
	}
	for _, want := range []string{"node/nextjs:file_convention:app:default", "node/nextjs:file_convention:pages:default"} {
		if !ids[want] {
			t.Errorf("file_convention IDs %v lack %q", ids, want)
		}
	}
}

func TestCatalog_MatchInFileHonoursDirectory(t *testing.T) {
	t.Parallel()

	catalog, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	for file, want := range map[string]bool{
		"app/migrations/0001_x.py": true,
		"/src/app/migrations/a.py": true,
		"app/migrations/sub/a.py":  true,
		"app/models.py":            false,
		"app/migrationsx/a.py":     false,
		"app/my_migrations/a.py":   false,
	} {
		_, got := catalog.MatchInFile("python", ShapeSupertype, "django.db.migrations", "Migration", "<clinit>", file)
		if got != want {
			t.Errorf("MatchInFile(%q) = %v, want %v", file, got, want)
		}
	}
}

func TestLoadDependencyEntries(t *testing.T) {
	t.Parallel()
	header := "schema_version: \"1\"\nlanguage: java\nframework:\n  name: acme\ndependency_entries:\n"
	valid := header + "  - functions: [\"org.acme.(Filter).doFilter#*\"]\n    when_called: [\"org.acme.(App).run#*\"]\n    when_present: [\"pkg:maven/org.acme/acme-web\"]\n"
	if _, err := Load("java/acme.yaml", []byte(valid)); err != nil {
		t.Fatalf("a file with only dependency entries: %v", err)
	}
	catalog, err := LoadFS(fstest.MapFS{"java/acme.yaml": {Data: []byte(valid)}})
	if err != nil {
		t.Fatal(err)
	}
	got := catalog.DependencyEntries()
	if len(got) != 1 || got[0].Framework != "acme" || got[0].Language != "java" || got[0].WhenPresent[0] != "pkg:maven/org.acme/acme-web" {
		t.Fatalf("DependencyEntries() = %+v", got)
	}
	for name, body := range map[string]string{
		"no when_called": "  - functions: [\"org.acme.(Filter).doFilter#*\"]\n",
		"no functions":   "  - when_called: [\"org.acme.(App).run#*\"]\n",
		"bare star":      "  - functions: [\"*\"]\n    when_called: [\"org.acme.(App).run#*\"]\n",
		"versioned purl": "  - functions: [\"a\"]\n    when_called: [\"b\"]\n    when_present: [\"pkg:maven/org.acme/acme-web@1.0\"]\n",
		"unknown field":  "  - functions: [\"a\"]\n    when_called: [\"b\"]\n    names: [\"c\"]\n",
	} {
		if _, err := Load("java/acme.yaml", []byte(header+body)); err == nil {
			t.Errorf("%s: want an error", name)
		}
	}
}

func TestEmbeddedDependencyEntries(t *testing.T) {
	t.Parallel()
	catalog, err := LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	frameworks := map[string]bool{}
	for _, e := range catalog.DependencyEntries() {
		frameworks[e.Language+"/"+e.Framework] = true
	}
	for _, want := range []string{"java/spring-boot", "python/aiohttp"} {
		if !frameworks[want] {
			t.Errorf("embedded catalog has no dependency entries for %s", want)
		}
	}
}
