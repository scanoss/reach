// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import "testing"

// routesByName maps each entry point of the graph to its route.
func routesByName(graph *CallGraph) map[string]string {
	routes := make(map[string]string)
	for _, fn := range graph.Functions {
		if fn.EntryKind != "" {
			routes[fn.ID.Name] = fn.EntryRoute
		}
	}
	return routes
}

func checkRoutes(t *testing.T, got map[string]string, want map[string]string) {
	t.Helper()
	for name, route := range want {
		r, ok := got[name]
		if !ok {
			t.Errorf("%s is not an entry point", name)
			continue
		}
		if r != route {
			t.Errorf("route of %s = %q, want %q", name, r, route)
		}
	}
}

func TestEntryRoute_Flask(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{"web.py": `from flask import Flask

app = Flask(__name__)

@app.post("/load")
def load():
    pass

@app.route("/items", methods=["GET", "POST"])
def items():
    pass

@app.route("/plain")
def plain():
    pass

@app.before_request
def hook():
    pass

@app.errorhandler(404)
def missing(e):
    pass

def view():
    pass

app.add_url_rule("/view", view_func=view)
`})
	checkRoutes(t, routesByName(graph), map[string]string{
		"load":    "POST /load",
		"items":   "GET,POST /items",
		"plain":   "/plain",
		"hook":    "",
		"missing": "",
		"view":    "/view",
	})
}

func TestEntryRoute_FastAPI(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{"api.py": `from fastapi import FastAPI

app = FastAPI()
PREFIX = "/dyn"

@app.get("/users/{id}")
async def user(id: int):
    pass

@app.api_route(path="/multi", methods=["PUT"])
async def multi():
    pass

@app.post(PREFIX)
async def dynamic():
    pass

@app.on_event("startup")
async def startup():
    pass

@app.middleware("http")
async def mw(request, call_next):
    pass
`})
	checkRoutes(t, routesByName(graph), map[string]string{
		"user":    "GET /users/{id}",
		"multi":   "PUT /multi",
		"dynamic": "",
		"startup": "",
		"mw":      "",
	})
}

func TestEntryRoute_Express(t *testing.T) {
	t.Parallel()
	graph := parseInlineNodeProject(t, map[string]string{"server.js": "const express = require('express');\n" +
		"const app = express();\n" +
		"const router = express.Router();\n" +
		"function load(req, res) {}\n" +
		"function chained(req, res) {}\n" +
		"function tpl(req, res) {}\n" +
		"function dyn(req, res) {}\n" +
		"function logger(req, res, next) {}\n" +
		"const base = '/x';\n" +
		"app.post('/load', load);\n" +
		"router.route('/chain').put(chained);\n" +
		"app.get(`/tpl`, tpl);\n" +
		"app.get(`${base}/dyn`, dyn);\n" +
		"app.use(logger);\n" +
		"module.exports = { app, router };\n",
	})
	checkRoutes(t, routesByName(graph), map[string]string{
		"load":    "POST /load",
		"chained": "PUT /chain",
		"tpl":     "GET /tpl",
		"dyn":     "",
		"logger":  "",
	})
}
