// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"regexp"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"

	"github.com/scanoss/reach/callgraph/entrypoints"
)

// What a Python application's own code says about its entry points beyond a
// decorator or a base class: a router another module declares, a value bound
// inside a function, a handler in any argument of a registration, and the
// callables a server or a framework recognizes by their signature.

// pythonHandlerDepth bounds how deep an argument is searched for handlers:
// on_startup=[partial(connect, url)].
const pythonHandlerDepth = 3

// bindLocalNames records the origin of the names bound anywhere below module
// level: a variable of a function (def create_app(): app = Flask(__name__)),
// the target of a with statement, and a parameter with a type
// (def register(app: Flask)). They share one table: a name bound to two
// origins in two functions has none.
func (s *pythonEntryScope) bindLocalNames(node *sitter.Node, src []byte) {
	switch node.Type() {
	case "assignment":
		s.bindLocal(node.ChildByFieldName("left"), node.ChildByFieldName("right"), src)
	case "as_pattern":
		if target := node.ChildByFieldName("alias"); target != nil && target.NamedChildCount() > 0 && node.NamedChildCount() > 0 {
			s.bindLocal(target.NamedChild(0), node.NamedChild(0), src)
		}
	case "typed_parameter", "typed_default_parameter":
		if declared := node.ChildByFieldName("type"); declared != nil && declared.NamedChildCount() > 0 && node.NamedChildCount() > 0 {
			s.bindLocal(node.NamedChild(0), declared.NamedChild(0), src)
		}
	}
	for i := 0; i < int(node.NamedChildCount()); i++ {
		s.bindLocalNames(node.NamedChild(i), src)
	}
}

func (s *pythonEntryScope) bindLocal(target, value *sitter.Node, src []byte) {
	if target == nil || target.Type() != goNodeIdentifier {
		return
	}
	name, origin := target.Content(src), s.exprOrigin(value, src)
	if prior, bound := s.locals[name]; bound && prior != origin {
		origin = ""
	}
	s.locals[name] = origin
}

// pythonValueRef splits a dotted origin into the module and the name read
// from it.
func pythonValueRef(origin string) valueRef {
	if dot := strings.LastIndex(origin, "."); dot > 0 {
		return valueRef{Module: origin[:dot], Name: origin[dot+1:]}
	}
	return valueRef{Name: origin}
}

// receiver returns what resolveReceiverRefs needs to settle a decorator or a
// registration on a value whose origin is not a cataloged package: it may be
// a value of another module of the project.
func pythonReceiver(origin, name string, shape entrypoints.Shape, hasPath bool) (receiverRef, bool) {
	value := pythonValueRef(origin)
	if value.Module == "" || !entryCatalog().Named(entryLanguagePython, shape, name) {
		return receiverRef{}, false
	}
	return receiverRef{Value: value, Language: entryLanguagePython, Shape: shape, Name: name, HasPath: hasPath}, true
}

// exportedValues returns where the module-level values of the file come
// from, and for a package's __init__ the names it re-exports.
func (s *pythonEntryScope) exportedValues(module string, isInit bool) map[valueRef]valueOrigin {
	out := make(map[valueRef]valueOrigin, len(s.origins))
	if isInit {
		for name := range s.analysis.FromImports {
			if origin := s.nameOrigin(name); origin != "" && origin != module+"."+name {
				out[valueRef{Module: module, Name: name}] = valueOrigin{Ref: pythonValueRef(origin)}
			}
		}
	}
	for name, origin := range s.origins {
		if origin == module+"."+name {
			continue
		}
		prefix, prefixed := s.prefixes[name]
		out[valueRef{Module: module, Name: name}] = valueOrigin{Ref: pythonValueRef(origin), Prefix: prefix, Prefixed: prefixed}
	}
	return out
}

// handlerRefs returns the functions an argument of a registration hands
// over: a name, a keyword's value (lifespan=start, python_callable=extract),
// the elements of a list, and the functions a wrapper call takes
// (login_required(view), partial(run, 1)). An instance, add_route("/x",
// Things()), names its class.
func (s *pythonEntryScope) handlerRefs(arg *sitter.Node, src []byte, module string, depth int) []EntryRef {
	if arg == nil || depth > pythonHandlerDepth {
		return nil
	}
	var out []EntryRef
	switch arg.Type() {
	case pythonKeywordArgument:
		refs := s.handlerRefs(arg.ChildByFieldName("value"), src, module, depth)
		for i := range refs {
			// sender=User scopes a signal: only a function is a handler here.
			refs[i].Class = false
		}
		return refs
	case "list", "tuple":
		for i := 0; i < int(arg.NamedChildCount()); i++ {
			out = append(out, s.handlerRefs(arg.NamedChild(i), src, module, depth+1)...)
		}
	case pythonNodeCall:
		if ref, ok := s.viewReference(arg.ChildByFieldName("function"), src, module); ok {
			ref.Class, ref.Instance = true, true
			out = append(out, ref)
		}
		if args := arg.ChildByFieldName("arguments"); args != nil {
			for i := 0; i < int(args.NamedChildCount()); i++ {
				out = append(out, s.handlerRefs(args.NamedChild(i), src, module, depth+1)...)
			}
		}
	default:
		if ref, ok := s.viewReference(arg, src, module); ok {
			ref.Class = depth == 0
			out = append(out, ref)
		}
	}
	return out
}

// pythonRegisteredMethod reports whether a framework that was handed a class,
// or an instance of one, calls this method of it: the constructor, __call__,
// a Falcon responder, and, for fire, every public method.
func pythonRegisteredMethod(name, framework string) bool {
	switch {
	case name == "__call__", name == "__init__", name == "<init>", pythonFalconResponder.MatchString(name):
		return true
	}
	return framework == "fire" && !strings.HasPrefix(name, "_") && !strings.HasPrefix(name, "<")
}

var pythonFalconResponder = regexp.MustCompile(`^on_(get|post|put|patch|delete|head|options|websocket)(_\w+)?$`)

// djangoMiddlewareMethods are what Django calls on a middleware object.
var djangoMiddlewareMethods = map[string]bool{
	"__call__": true, "__acall__": true, "process_view": true, "process_exception": true,
	"process_template_response": true,
}

// pythonProtocolMark recognizes a callable a server or a framework finds by
// its signature, which nothing in the code need say otherwise: a WSGI
// application (PEP 3333), an ASGI application, a Django middleware (built
// with get_response), a Falcon responder, and a pytest hook. They occur in
// libraries as well, so none shows that its module is a program.
func (s *pythonEntryScope) pythonProtocolMark(decl *FunctionDecl) (EntryMark, bool) {
	params := make([]string, 0, len(decl.Parameters))
	for i := range decl.Parameters {
		if name := decl.Parameters[i].Name; i > 0 || (name != "self" && name != "cls") {
			params = append(params, name)
		}
	}
	callable := decl.ID.Type == "" || decl.ID.Name == "__call__"
	framework := ""
	switch signature := strings.Join(params, ","); {
	case callable && (signature == "environ,start_response" || signature == "env,start_response"):
		framework = "wsgi"
	case callable && signature == "scope,receive,send":
		framework = "asgi"
	case decl.ID.Type == "" && signature == "get_response",
		s.djangoMiddleware[decl.ID.Type] && djangoMiddlewareMethods[decl.ID.Name]:
		framework = "django"
	case decl.ID.Type != "" && pythonFalconResponder.MatchString(decl.ID.Name) && len(params) >= 2 && strings.HasPrefix(params[0], "req") && strings.HasPrefix(params[1], "res"):
		framework = "falcon"
	case decl.ID.Type == "" && strings.HasPrefix(decl.ID.Name, "pytest_"):
		framework = "pytest"
	default:
		return EntryMark{}, false
	}
	return EntryMark{Kind: RootKindFrameworkEntry, Framework: framework}, true
}

// findDjangoMiddleware records the classes whose constructor takes Django's
// get_response.
func (s *pythonEntryScope) findDjangoMiddleware() {
	s.djangoMiddleware = make(map[string]bool)
	for i := range s.analysis.Functions {
		decl := &s.analysis.Functions[i]
		if decl.ID.Type == "" || (decl.ID.Name != "__init__" && decl.ID.Name != "<init>") {
			continue
		}
		for j := range decl.Parameters {
			if decl.Parameters[j].Name == "get_response" {
				s.djangoMiddleware[decl.ID.Type] = true
			}
		}
	}
}

// djangoErrorHandlers are the names a URLconf assigns its error views to.
var djangoErrorHandlers = map[string]bool{"handler400": true, "handler403": true, "handler404": true, "handler500": true}

// errorHandlerRefs returns the views of handler404 = views.not_found.
func (s *pythonEntryScope) errorHandlerRefs(root *sitter.Node, src []byte, module string) []EntryRef {
	var out []EntryRef
	for i := 0; i < int(root.NamedChildCount()); i++ {
		stmt := root.NamedChild(i)
		if stmt.Type() != nodeExpressionStatement || stmt.NamedChildCount() == 0 || stmt.NamedChild(0).Type() != "assignment" {
			continue
		}
		left, right := stmt.NamedChild(0).ChildByFieldName("left"), stmt.NamedChild(0).ChildByFieldName("right")
		if left == nil || right == nil || !djangoErrorHandlers[left.Content(src)] {
			continue
		}
		if ref, ok := s.viewReference(right, src, module); ok {
			ref.Mark = EntryMark{Kind: RootKindFrameworkEntry, Rule: "django/error-handler", Framework: "django"}
			out = append(out, ref)
		}
	}
	return out
}

// pythonShebang matches a script a shell runs with Python.
var pythonShebang = regexp.MustCompile(`^#!.*\bpython[0-9.]*\b`)

// pythonRunsAsScript reports whether running the file is what it is for: a
// package's __main__.py (python -m pkg), or a script with a shebang.
func pythonRunsAsScript(filePath string, src []byte) bool {
	return strings.HasSuffix(strings.TrimSuffix(filePath, ".py"), "__main__") || pythonShebang.Match(src)
}
