// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// httpByName maps each entry point of the graph to whether it serves an HTTP route.
func httpByName(graph *CallGraph) map[string]bool {
	out := make(map[string]bool)
	for _, fn := range graph.Functions {
		if fn.EntryKind != "" {
			out[fn.ID.Name] = fn.EntryHTTP
		}
	}
	return out
}

func checkHTTP(t *testing.T, got map[string]bool, want map[string]bool) {
	t.Helper()
	for name, http := range want {
		if h, ok := got[name]; !ok {
			t.Errorf("%s is not an entry point", name)
		} else if h != http {
			t.Errorf("%s serves an HTTP route = %v, want %v", name, h, http)
		}
	}
}

// A NestJS handler's route joins the controller's path and the method decorator's.
func TestEntryRoute_NestJSController(t *testing.T) {
	t.Parallel()
	graph := parseInlineNodeProject(t, map[string]string{
		"users.controller.ts": `import { Controller, Get, Post } from '@nestjs/common';

@Controller('users')
export class UsersController {
  @Get(':id')
  findOne() { return 1; }

  @Post()
  create() { return 2; }
}
`,
		"health.controller.ts": `import { Controller, Get } from '@nestjs/common';

@Controller()
export class HealthController {
  @Get('health')
  check() { return 'ok'; }
}
`,
	})
	checkRoutes(t, routesByName(graph), map[string]string{
		"findOne": "GET /users/:id",
		"create":  "POST /users",
		"check":   "GET /health",
	})
	checkHTTP(t, httpByName(graph), map[string]bool{"findOne": true, "create": true, "check": true})
}

// A Flask blueprint and a FastAPI router declared in the same file prefix their routes; a prefix
// that is not a literal gives no route rather than a partial one.
func TestEntryRoute_RouterPrefixes(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{
		"users.py": `from flask import Blueprint

bp = Blueprint("users", __name__, url_prefix="/users")

@bp.get("/<id>")
def get_user(id):
    pass
`,
		"items.py": `from fastapi import APIRouter

router = APIRouter(prefix="/items")

@router.get("/{id}")
def get_item(id: int):
    pass
`,
		"dyn.py": `from fastapi import APIRouter

PREFIX = "/v" + "1"
dynamic = APIRouter(prefix=PREFIX)

@dynamic.get("/ping")
def ping():
    pass
`,
	})
	checkRoutes(t, routesByName(graph), map[string]string{
		"get_user": "GET /users/<id>",
		"get_item": "GET /items/{id}",
		"ping":     "",
	})
	checkHTTP(t, httpByName(graph), map[string]bool{"get_user": true, "get_item": true, "ping": true})
}

// A route whose path is not a literal still serves HTTP; hooks, startup handlers, middleware and
// tasks do not.
func TestEntryHTTP_RoutesAndOtherEntries(t *testing.T) {
	t.Parallel()
	py := parseInlinePythonFiles(t, map[string]string{"app.py": `from flask import Flask
from fastapi import FastAPI
from celery import shared_task

app = Flask(__name__)
api = FastAPI()
PREFIX = "/load"

@app.post(PREFIX)
def load():
    pass

@app.before_request
def hook():
    pass

@api.on_event("startup")
def startup():
    pass

@shared_task
def retrain():
    pass
`})
	checkHTTP(t, httpByName(py), map[string]bool{"load": true, "hook": false, "startup": false, "retrain": false})
	node := parseInlineNodeProject(t, map[string]string{"server.js": "const express = require('express');\n" +
		"const app = express();\n" +
		"function ask(req, res) {}\n" +
		"function logger(req, res, next) {}\n" +
		"app.post('/ask', ask);\n" +
		"app.use(logger);\n"})
	checkHTTP(t, httpByName(node), map[string]bool{"ask": true, "logger": false})
}

func TestJoinRoute(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct{ prefix, route, want string }{
		{"/users", "GET /<id>", "GET /users/<id>"},
		{"users/", "GET /", "GET /users"},
		{"/", "GET /health", "GET /health"},
		{"/items", "/x", "/items/x"},
		{"/items", "", ""},
	} {
		if got := joinRoute(tc.prefix, tc.route); got != tc.want {
			t.Errorf("joinRoute(%q, %q) = %q, want %q", tc.prefix, tc.route, got, tc.want)
		}
	}
}
