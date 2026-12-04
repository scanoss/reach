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

// frameworksByName maps each entry point of the graph to its framework.
func frameworksByName(graph *CallGraph) map[string]string {
	frameworks := make(map[string]string)
	for _, fn := range graph.Functions {
		if fn.EntryKind != "" {
			frameworks[fn.ID.Name] = fn.EntryFramework
		}
	}
	return frameworks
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
			t.Errorf("%s = %q, want %q", name, r, route)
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
	checkRoutes(t, frameworksByName(graph), map[string]string{"load": "flask", "hook": "flask", "view": "flask"})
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
	checkRoutes(t, frameworksByName(graph), map[string]string{"user": "fastapi", "startup": "fastapi"})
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
	checkRoutes(t, frameworksByName(graph), map[string]string{"load": "express", "logger": "express"})
}

// A task queue entry point names its framework and has no route; a main guard names neither.
func TestEntryFramework_TaskAndMain(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{"jobs.py": `from celery import shared_task

@shared_task
def retrain():
    pass

def main():
    pass

if __name__ == "__main__":
    main()
`})
	checkRoutes(t, frameworksByName(graph), map[string]string{"retrain": "celery", "<module>": ""})
	checkRoutes(t, routesByName(graph), map[string]string{"retrain": ""})
}

// An agent tool is an entry point: the model calls it. It names its framework and has no route.
func TestEntryFramework_AgentTools(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{
		"lc.py": `from langchain_core.tools import tool, BaseTool

@tool
def search(q: str) -> str:
    return q

class Shell(BaseTool):
    def _run(self, cmd: str) -> str:
        return cmd

def helper():
    pass
`,
		"server.py": `from mcp.server.fastmcp import FastMCP

mcp = FastMCP("files")

@mcp.tool()
def read_file(path: str) -> str:
    return path

@mcp.resource("config://app")
def config() -> str:
    return ""
`,
		"agent.py": `from agents import function_tool

@function_tool
def weather(city: str) -> str:
    return city
`,
		"crew.py": `from crewai.tools import tool

@tool("Fetch")
def fetch(url: str) -> str:
    return url
`,
	})
	checkRoutes(t, frameworksByName(graph), map[string]string{
		"search": "langchain", "_run": "langchain", "read_file": "mcp", "config": "mcp",
		"weather": "openai-agents", "fetch": "crewai",
	})
}
