// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// httpRouteNames are the registration and decorator names that declare an HTTP route, with or
// without a literal path; hooks, middleware (use), tasks and commands are not among them.
var httpRouteNames = map[string]bool{
	"get": true, "post": true, "put": true, "delete": true, "del": true, "patch": true,
	"head": true, "options": true, "trace": true, "all": true, "route": true, "api_route": true,
	"add_url_rule": true, "add_api_route": true, "add_route": true, "path": true, "re_path": true, "url": true,
}

// isHTTPRoute reports whether a catalog name declares an HTTP route (NestJS writes it Get).
func isHTTPRoute(name string) bool {
	return httpRouteNames[strings.ToLower(name)]
}

// joinRoute prefixes the path of a route ("GET /x", "/x") with a router's prefix ("/users").
func joinRoute(prefix, route string) string {
	if route == "" || prefix == "" {
		return route
	}
	method, path, hasMethod := strings.Cut(route, " ")
	if !hasMethod {
		method, path = "", route
	}
	joined := ""
	if p := strings.Trim(prefix, "/"); p != "" {
		joined = "/" + p
	}
	if rest := strings.TrimPrefix(path, "/"); rest != "" {
		joined += "/" + rest
	}
	if joined == "" {
		joined = "/"
	}
	if method == "" {
		return joined
	}
	return method + " " + joined
}

// routeVerbs are the registration names that fix the HTTP method.
var routeVerbs = map[string]bool{
	"get": true, "post": true, "put": true, "delete": true, "patch": true,
	"head": true, "options": true, "trace": true,
}

// formatRoute joins the method a registration name implies (or the listed
// methods) with a literal path. Only a path starting with "/" is a route, so
// @app.on_event("startup") and @app.middleware("http") give none.
func formatRoute(name, path string, methods []string) string {
	if !strings.HasPrefix(path, "/") {
		return ""
	}
	if routeVerbs[name] {
		methods = []string{name}
	}
	if len(methods) == 0 {
		return path
	}
	upper := make([]string, len(methods))
	for i, method := range methods {
		upper[i] = strings.ToUpper(method)
	}
	return strings.Join(upper, ",") + " " + path
}

// pythonDecoratorRoute reads the route of a decorator such as
// @app.post("/x") or @app.route("/x", methods=["POST"]).
func pythonDecoratorRoute(expr *sitter.Node, name string, src []byte) string {
	if expr == nil || expr.Type() != pythonNodeCall {
		return ""
	}
	return pythonCallRoute(expr.ChildByFieldName("arguments"), name, src)
}

// pythonCallRoute reads a route from call arguments: the first positional
// string or a path=/rule= keyword, and a methods= list.
func pythonCallRoute(args *sitter.Node, name string, src []byte) string {
	if args == nil {
		return ""
	}
	var path string
	var methods []string
	positional := 0
	for i := 0; i < int(args.NamedChildCount()); i++ {
		arg := args.NamedChild(i)
		if arg.Type() != pythonKeywordArgument {
			if positional == 0 {
				path, _ = pythonLiteralStringContent(arg, src)
			}
			positional++
			continue
		}
		keyword, value := arg.ChildByFieldName("name"), arg.ChildByFieldName("value")
		if keyword == nil || value == nil {
			continue
		}
		switch keyword.Content(src) {
		case "path", "rule":
			path, _ = pythonLiteralStringContent(value, src)
		case "methods":
			methods = pythonStringItems(value, src)
		}
	}
	return formatRoute(name, path, methods)
}

// nodeCallRoute reads the route of a registration such as app.get('/x', h)
// or app.route('/x').post(h).
func nodeCallRoute(call *sitter.Node, src []byte) string {
	function := call.ChildByFieldName("function")
	if function == nil {
		return ""
	}
	property := function.ChildByFieldName("property")
	if property == nil {
		return ""
	}
	path, ok := nodeLiteralString(call.ChildByFieldName("arguments"), src)
	if !ok {
		if object := function.ChildByFieldName("object"); object != nil && object.Type() == nodeCallExpression {
			path, _ = nodeLiteralString(object.ChildByFieldName("arguments"), src)
		}
	}
	return formatRoute(property.Content(src), path, nil)
}

// nodeLiteralString returns the first argument when it is a string or a
// template string without substitutions.
func nodeLiteralString(args *sitter.Node, src []byte) (string, bool) {
	if args == nil || args.NamedChildCount() == 0 {
		return "", false
	}
	arg := args.NamedChild(0)
	switch arg.Type() {
	case nodeStringNode, nodeTemplateString:
		for i := 0; i < int(arg.NamedChildCount()); i++ {
			if arg.NamedChild(i).Type() != "string_fragment" {
				return "", false
			}
		}
		text := arg.Content(src)
		if len(text) < 2 {
			return "", false
		}
		return text[1 : len(text)-1], true
	}
	return "", false
}
