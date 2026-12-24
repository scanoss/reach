// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"
	"testing"
)

// entryLayout is a small application and what its entry points are, by the
// end of the function's key: the framework that calls it, or "" for a
// function that is no entry point.
type entryLayout struct {
	files map[string]string
	want  map[string]string
}

func (l entryLayout) check(t *testing.T, ecosystem string, parser Parser, importPath string) {
	t.Helper()
	builder := NewBuilderForEcosystem(ecosystem, parser)
	graph, err := builder.BuildFromDirectories([]PackageDir{{Dir: writePythonTree(t, l.files), ImportPath: importPath}}, nil)
	if err != nil {
		t.Fatalf("BuildFromDirectories: %v", err)
	}
	for suffix, framework := range l.want {
		found := false
		for key, decl := range graph.Functions {
			if key != suffix && !strings.HasSuffix(key, "/"+suffix) && !strings.HasSuffix(key, "."+suffix) {
				continue
			}
			found = true
			if decl.EntryFramework != framework || (framework == "") != (decl.EntryKind == "") {
				t.Errorf("%s: entry kind %q of framework %q (%s), want framework %q", key, decl.EntryKind, decl.EntryFramework, decl.EntryRule, framework)
			}
		}
		if !found {
			t.Errorf("no function %s in the graph", suffix)
		}
	}
}

func TestNodeEntryLayouts(t *testing.T) {
	t.Parallel()
	const express = `{"dependencies":{"express":"4"}}`
	cases := map[string]entryLayout{
		"router of another module": {
			files: map[string]string{
				"package.json": express,
				"router.js":    "const express = require('express');\nmodule.exports = express.Router();\n",
				"app.ts":       "import express from 'express';\nexport const app = express();\n",
				"index.ts":     "export { app as server } from './app';\n",
				"users.js":     "const router = require('./router');\nrouter.get('/users', listUsers);\nfunction listUsers() {}\n",
				"items.ts":     "import { server } from './index';\nserver.post('/items', addItem);\nfunction addItem() {}\n",
				"cache.ts":     "export const cache = new Map();\n",
				"read.ts":      "import { cache } from './cache';\ncache.get('/items', onMiss);\nfunction onMiss() {}\n",
			},
			want: map[string]string{"listUsers": "express", "addItem": "express", "onMiss": ""},
		},
		"router made by a function of another module": {
			files: map[string]string{
				"package.json": express,
				"app.js":       "const express = require('express');\nfunction createApp() { const app = express(); return app; }\nmodule.exports = { createApp };\n",
				"main.js":      "const { createApp } = require('./app');\nconst app = createApp();\napp.get('/x', handleX);\nfunction handleX() {}\n",
			},
			want: map[string]string{"handleX": "express"},
		},
		"router passed as a parameter": {
			files: map[string]string{
				"package.json": express,
				"routes.js":    "module.exports = function (app) {\n  app.route('/x').get(getX).post(postX);\n  app.use(audit);\n};\nfunction getX() {}\nfunction postX() {}\nfunction audit() {}\n",
				"store.js":     "module.exports = function (cache) { cache.get('users', onMiss); };\nfunction onMiss() {}\n",
			},
			want: map[string]string{"getX": "express", "postX": "express", "audit": "express", "onMiss": ""},
		},
		"parameter without the framework": {
			files: map[string]string{
				"package.json": `{"dependencies":{"left-pad":"1"}}`,
				"routes.js":    "module.exports = function (app) { app.get('/x', getX); };\nfunction getX() {}\n",
			},
			want: map[string]string{"getX": ""},
		},
		"handlers in objects and lists": {
			files: map[string]string{
				"package.json": `{"dependencies":{"fastify":"4","express":"4"}}`,
				"a.js":         "const fastify = require('fastify')();\nfastify.route({ method: 'GET', url: '/a', schema: shape, handler: listA, preHandler: [check] });\nfunction listA() {}\nfunction check() {}\nconst shape = {};\n",
				"g.js":         "const { ApolloServer } = require('@apollo/server');\nconst resolvers = { Query: { user: getUser }, Mutation: { addUser() {} } };\nfunction getUser() {}\nnew ApolloServer({ typeDefs: '', resolvers });\n",
			},
			want: map[string]string{"listA": "fastify", "check": "fastify", "getUser": "graphql-servers", "addUser": "graphql-servers"},
		},
		"functions and constructors that register": {
			files: map[string]string{
				"package.json": express,
				"h.js":         "const { createServer } = require('node:https');\ncreateServer({}, onSecure);\nfunction onSecure() {}\n",
				"w.js":         "const { Worker } = require('bullmq');\nnew Worker('video', processJob);\nfunction processJob() {}\n",
				"s.js":         "const io = require('socket.io')();\nio.on('connection', (socket) => { socket.on('msg', onMessage); });\nfunction onMessage() {}\n",
				"l.js":         "function createServer(fn) {}\ncreateServer(mine);\nfunction mine() {}\n",
			},
			want: map[string]string{"onSecure": "node-http", "processJob": "job-queues", "onMessage": "socket-io", "mine": ""},
		},
		"server actions": {
			files: map[string]string{
				"package.json": `{"dependencies":{"next":"15"}}`,
				"actions.ts":   "// Actions.\n'use server';\nexport async function createUser() {}\nfunction helper() {}\n",
				"form.tsx":     "export function Form() {\n  async function save() { 'use server'; }\n  return save;\n}\n",
			},
			want: map[string]string{"createUser": "react", "save": "react", "helper": "", "Form": ""},
		},
		"file conventions belong to the application root": {
			files: map[string]string{
				"package.json":                 `{"dependencies":{"next":"15"}}`,
				"src/app/x/page.tsx":           "export default function Page() {}\n",
				"src/middleware.ts":            "export function middleware() {}\n",
				"src/components/pages/Foo.tsx": "export default function Foo() {}\n",
				"src/lib/instrumentation.ts":   "export function register() {}\n",
				"apps/web/next.config.js":      "module.exports = {};\n",
				"apps/web/app/page.tsx":        "export default function WebPage() {}\n",
			},
			want: map[string]string{"Page": "nextjs", "middleware": "nextjs", "WebPage": "nextjs", "Foo": "", "register": ""},
		},
		"handlers of a default export": {
			files: map[string]string{
				"package.json": `{"devDependencies":{"wrangler":"3"}}`,
				"src/index.ts": "export default { async fetch(req) {}, async queue(batch) {}, helper() {} } satisfies ExportedHandler;\n",
			},
			want: map[string]string{"fetch": "cloudflare-workers", "queue": "cloudflare-workers", "helper": ""},
		},
		"classes a framework calls": {
			files: map[string]string{
				"package.json": `{"dependencies":{"@nestjs/common":"10"}}`,
				"auth.ts":      "import { CanActivate, Injectable } from '@nestjs/common';\n@Injectable()\nexport class AuthGuard implements CanActivate { canActivate() { return true; } other() {} }\n",
				"job.ts":       "import { WorkerHost } from '@nestjs/bullmq';\nabstract class Base extends WorkerHost {}\nexport class Jobs extends Base { process() {} }\n",
				"plain.ts":     "interface CanActivate {}\nexport class Mine implements CanActivate { canActivate() { return true; } }\n",
			},
			want: map[string]string{"(AuthGuard).canActivate": "nestjs", "(AuthGuard).other": "", "(Jobs).process": "nestjs", "(Mine).canActivate": ""},
		},
		"handler a CDK stack deploys": {
			files: map[string]string{
				"package.json":     `{"dependencies":{"aws-cdk-lib":"2"}}`,
				"lib/stack.ts":     "import * as path from 'path';\nimport { NodejsFunction } from 'aws-cdk-lib/aws-lambda-nodejs';\nimport * as lambda from 'aws-cdk-lib/aws-lambda';\nexport class S { constructor(scope: any) {\n  new NodejsFunction(scope, 'A', { entry: 'lambda/orders.ts', handler: 'processOrder' });\n  new NodejsFunction(scope, 'B', { entry: path.join(__dirname, '../lambda/bills.ts') });\n  new lambda.Function(scope, 'C', { code: lambda.Code.fromAsset('fns'), handler: 'mail.send' });\n} }\n",
				"lambda/orders.ts": "export const processOrder = async () => {};\nexport const unused = async () => {};\n",
				"lambda/bills.ts":  "export async function handler() {}\n",
				"fns/mail.ts":      "export async function send() {}\n",
			},
			want: map[string]string{"processOrder": "aws-lambda", "unused": "", "bills.handler": "aws-lambda-handlers", "send": "aws-lambda"},
		},
	}
	for name, layout := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			layout.check(t, ecosystemNode, NewNodeParser(), "")
		})
	}
}

// Files a program starts by path, and the ways a module asks whether it is
// the program, make its body one.
func TestNodeProgramModules(t *testing.T) {
	t.Parallel()
	graph, err := NewBuilderForEcosystem(ecosystemNode, NewNodeParser()).BuildFromDirectories([]PackageDir{{Dir: writePythonTree(t, map[string]string{
		"package.json": `{"name":"x","main":"none.js","scripts":{"dev":"nodemon src/dev.js"}}`,
		"start.js":     "const { Worker } = require('worker_threads');\nnew Worker('./worker.js');\nnew Worker(new URL('./other.js', import.meta.url));\nrequire('child_process').fork('./child.js');\n",
		"worker.js":    "work();\nfunction work() {}\n",
		"other.js":     "work();\nfunction work() {}\n",
		"child.js":     "work();\nfunction work() {}\n",
		"src/dev.js":   "work();\nfunction work() {}\n",
		"meta.mjs":     "if (import.meta.main) { work(); }\nfunction work() {}\n",
		"url.mjs":      "if (import.meta.url === pathToFileURL(process.argv[1]).href) { work(); }\nfunction work() {}\n",
		"deno.ts":      "Deno.serve(work);\nfunction work() {}\n",
		"plain.js":     "work();\nfunction work() {}\n",
		"lib.js":       "function main() {}\n",
		"run.js":       "function main() {}\nmain();\n",
	})}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, module := range []string{"worker", "other", "child", "src/dev", "meta", "url", "deno"} {
		if decl := graph.Functions[module+".<module>"]; decl == nil || decl.EntryKind != RootKindMain {
			t.Errorf("%s is not a program: %+v", module, decl)
		}
	}
	if decl := graph.Functions["plain.<module>"]; decl == nil || decl.EntryKind != "" {
		t.Errorf("plain is a program: %+v", decl)
	}
	if isMainFunction(graph.Functions["lib.main"]) || !isMainFunction(graph.Functions["run.main"]) {
		t.Error("a main nothing mentions starts a program, or one the module calls does not")
	}
}

func TestPythonEntryLayouts(t *testing.T) {
	t.Parallel()
	cases := map[string]entryLayout{
		"app of another module": {
			files: map[string]string{
				"shop/__init__.py":     "from flask import Flask\nfrom .api import bp\napp = Flask(__name__)\n",
				"shop/api/__init__.py": "from .routes import bp\n",
				"shop/api/routes.py":   "from flask import Blueprint\nbp = Blueprint('api', __name__, url_prefix='/api')\n",
				"shop/views.py":        "from shop import app, bp\n@app.route('/')\ndef index(): ...\n@bp.get('/items')\ndef items(): ...\n@app.cli.command('seed')\ndef seed(): ...\n",
				"shop/more.py":         "from . import app\nfrom .cache import cache\ndef about(): ...\ndef miss(): ...\napp.add_url_rule('/about', view_func=about)\n@cache.get('/x')\ndef cached(): ...\n",
				"shop/cache.py":        "from redis import Redis\ncache = Redis()\n",
			},
			want: map[string]string{"index": "flask", "items": "flask", "seed": "flask", "about": "flask", "cached": "", "miss": ""},
		},
		"app bound in a function": {
			files: map[string]string{
				"a.py": "from flask import Flask\ndef index(): ...\ndef build():\n    app = Flask(__name__)\n    app.add_url_rule('/', view_func=index)\n    return app\n",
				"b.py": "from fastapi import FastAPI, BackgroundTasks\ndef notify(): ...\ndef send(tasks: BackgroundTasks):\n    tasks.add_task(notify, 1)\n",
				"c.py": "def on_x(): ...\ndef build(db):\n    db.add_job(on_x)\n",
			},
			want: map[string]string{"index": "flask", "notify": "fastapi", "on_x": ""},
		},
		"handlers in any argument": {
			files: map[string]string{
				"a.py": "from fastapi import FastAPI, Depends\nasync def lifespan(app): ...\napp = FastAPI(lifespan=lifespan)\ndef get_db(): ...\nclass Pager:\n    def __call__(self): ...\n    def helper(self): ...\n@app.get('/x')\ndef x(db=Depends(get_db), p=Depends(Pager())): ...\n",
				"b.py": "from django.db.models.signals import post_save\nfrom m import User\ndef on_save(sender, **kw): ...\npost_save.connect(on_save, sender=User)\n",
				"c.py": "import argparse\ndef run(args): ...\nparser = argparse.ArgumentParser()\nparser.add_subparsers().add_parser('run').set_defaults(func=run)\n",
				"d.py": "from starlette.applications import Starlette\ndef start(): ...\napp = Starlette(on_startup=[start])\n",
				"m.py": "class User:\n    def __init__(self): ...\n",
			},
			want: map[string]string{
				"lifespan": "fastapi", "get_db": "fastapi", "(Pager).__call__": "fastapi", "(Pager).helper": "",
				"on_save": "django", "c.run": "argparse", "d.start": "starlette", "m.(User).<init>": "",
			},
		},
		"callables found by signature": {
			files: map[string]string{
				"wsgi.py":  "def application(environ, start_response): ...\nclass App:\n    async def __call__(self, scope, receive, send): ...\n    def other(self, scope): ...\n",
				"mid.py":   "class Timing:\n    def __init__(self, get_response): ...\n    def __call__(self, request): ...\n    def process_view(self, request, f, a, k): ...\n    def helper(self): ...\nclass Plain:\n    def process_view(self, request): ...\n",
				"res.py":   "class Things:\n    def on_get(self, req, resp): ...\nclass Player:\n    def on_get(self, item): ...\n",
				"urls.py":  "from . import views\nhandler404 = views.not_found\n",
				"views.py": "def not_found(request, exception): ...\n",
			},
			want: map[string]string{
				"application": "wsgi", "(App).__call__": "asgi", "(App).other": "",
				"(Timing).__call__": "django", "(Timing).process_view": "django", "(Timing).helper": "", "(Plain).process_view": "",
				"(Things).on_get": "falcon", "(Player).on_get": "", "not_found": "django",
			},
		},
	}
	for name, layout := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			layout.check(t, ecosystemPython, NewPythonParser(), "")
		})
	}
}

// A package others install keeps its public API next to the command it
// installs; an application does not.
func TestPythonPackageKeepsItsPublicAPI(t *testing.T) {
	t.Parallel()
	files := func(manifest string) map[string]string {
		return map[string]string{
			"pyproject.toml":   manifest,
			"libx/__init__.py": "",
			"libx/api.py":      "def sink(): ...\ndef verify():\n    sink()\n",
			"libx/cli.py":      "def main(): ...\n",
		}
	}
	parser := func() Parser { return NewPythonParser() }
	wantNoCallersRoot(t, scopeCase{ecosystem: ecosystemPython, parser: parser, target: "sink", files: files("[project]\nname='libx'\n[build-system]\nrequires=['hatchling']\n")}.trace(t), "verify")
	wantUnreachable(t, scopeCase{ecosystem: ecosystemPython, parser: parser, target: "sink", files: files("[project]\nname='libx'\n")}.trace(t))
}

// Entry-point groups, __main__.py and a shebang say what other programs load
// and what runs as one.
func TestPythonManifestGroupsAndScripts(t *testing.T) {
	t.Parallel()
	graph, err := NewBuilderForEcosystem(ecosystemPython, NewPythonParser()).BuildFromDirectories([]PackageDir{{Dir: writePythonTree(t, map[string]string{
		"pyproject.toml":  "[project.entry-points.\"app.plugins\"]\na = \"pkg.plugs:make\"\n[tool.poetry.plugins.\"console_scripts\"]\nb = \"pkg.cli:start\"\n[tool.other]\nc = \"pkg.cli:unrelated\"\n",
		"pkg/__init__.py": "",
		"pkg/plugs.py":    "def make(): ...\n",
		"pkg/cli.py":      "def start(): ...\ndef unrelated(): ...\n",
		"pkg/__main__.py": "from pkg.cli import start\nstart()\n",
		"tool.py":         "#!/usr/bin/env python3\nprint(len('x'))\n",
		"plain.py":        "print(len('x'))\n",
	})}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for key, want := range map[string]RootKind{
		"pkg.plugs.make": RootKindFrameworkEntry, "pkg.cli.start": RootKindMain, "pkg.cli.unrelated": "",
		"pkg.__main__.<module>": RootKindMain, "tool.<module>": RootKindMain, "plain.<module>": "",
	} {
		if decl := graph.Functions[key]; decl == nil || decl.EntryKind != want {
			t.Errorf("%s: %+v, want kind %q", key, decl, want)
		}
	}
}
