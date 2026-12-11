// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path"
	"path/filepath"
	"strings"

	sitter "github.com/smacker/go-tree-sitter"
)

// node_directory_getters.go reads the exports a module defines once per file
// of one of its directories, in a loop over the directory listing, each with
// a getter that loads the file (body-parser 1.0–1.11, index.js):
//
//	var parsersDir = path.join(__dirname, 'lib', 'types')
//	fs.readdirSync(parsersDir).forEach(function onfilename(filename) {
//	  var loc = path.resolve(parsersDir, filename)
//	  var name = path.basename(filename, '.js')
//	  function load() { return mod = require(loc) }
//	  Object.defineProperty(exports, name, { get: load })
//	})
//
// The export `json` is then the module lib/types/json.js. Only that shape is
// read: the directory is __dirname joined with string literals, the name is
// the file's base name with the extension the loop strips, and a require in
// the loop loads the directory joined with the file name. Any other loop
// defines nothing the build can name.

// nodeDirectoryGetter is a module's directory of getter-defined exports.
type nodeDirectoryGetter struct {
	// dir is the directory, slash-separated and relative to the module's.
	dir string
	// ext is the extension the export name drops (".js").
	ext string
	// site is the property definition, for the export's line.
	site *sitter.Node
}

// nodeDirectoryGetterOf finds the loop among the module's top-level
// statements; ok is false when it has none.
func nodeDirectoryGetterOf(statements []*sitter.Node, src []byte) (nodeDirectoryGetter, bool) {
	dirs := nodeTopLevelDirs(statements, src)
	for _, stmt := range statements {
		if stmt.Type() != nodeExpressionStatement || stmt.NamedChildCount() == 0 {
			continue
		}
		if g, ok := nodeReaddirLoop(stmt.NamedChild(0), src, dirs); ok {
			return g, true
		}
	}
	return nodeDirectoryGetter{}, false
}

// nodeTopLevelDirs maps each top-level variable whose value is a directory of
// the module (`path.join(__dirname, 'lib', 'types')`) to that directory.
func nodeTopLevelDirs(statements []*sitter.Node, src []byte) map[string]string {
	out := map[string]string{}
	for _, stmt := range statements {
		if stmt.Type() != nodeLexicalDeclaration && stmt.Type() != nodeVariableDeclaration {
			continue
		}
		nodeEachNamedChild(stmt, func(d *sitter.Node) {
			name, value := d.ChildByFieldName("name"), d.ChildByFieldName("value")
			if d.Type() != nodeVariableDeclarator || name == nil || name.Type() != goNodeIdentifier || value == nil {
				return
			}
			if dir, ok := nodeModuleDir(value, src); ok {
				out[name.Content(src)] = dir
			}
		})
	}
	return out
}

// nodeModuleDir is the directory `path.join(__dirname, 'a', 'b')` (or
// path.resolve) names, relative to the module's: "a/b".
func nodeModuleDir(expr *sitter.Node, src []byte) (string, bool) {
	args, ok := nodePathCall(expr, src)
	if !ok || len(args) == 0 || args[0].Type() != goNodeIdentifier || args[0].Content(src) != "__dirname" {
		return "", false
	}
	parts := []string{"."}
	for _, a := range args[1:] {
		if a.Type() != nodeStringNode {
			return "", false
		}
		parts = append(parts, unquoteNodeString(a.Content(src)))
	}
	dir := path.Clean(path.Join(parts...))
	if dir == "." || strings.HasPrefix(dir, "..") || path.IsAbs(dir) {
		return "", false
	}
	return dir, true
}

// nodePathCall returns the arguments of `<x>.join(..)` or `<x>.resolve(..)`.
func nodePathCall(expr *sitter.Node, src []byte) ([]*sitter.Node, bool) {
	if expr == nil || expr.Type() != nodeCallExpression {
		return nil, false
	}
	fn, args := expr.ChildByFieldName("function"), expr.ChildByFieldName("arguments")
	if fn == nil || args == nil || fn.Type() != nodeMemberExpression {
		return nil, false
	}
	if p := fn.ChildByFieldName("property"); p == nil || (p.Content(src) != "join" && p.Content(src) != "resolve") {
		return nil, false
	}
	var out []*sitter.Node
	nodeEachNamedChild(args, func(a *sitter.Node) { out = append(out, a) })
	return out, true
}

// nodeReaddirLoop reads `<fs>.readdirSync(dir).forEach(function (file) {..})`.
func nodeReaddirLoop(expr *sitter.Node, src []byte, dirs map[string]string) (nodeDirectoryGetter, bool) {
	var none nodeDirectoryGetter
	if expr.Type() != nodeCallExpression {
		return none, false
	}
	fn, args := expr.ChildByFieldName("function"), expr.ChildByFieldName("arguments")
	if fn == nil || args == nil || fn.Type() != nodeMemberExpression || args.NamedChildCount() != 1 {
		return none, false
	}
	if p := fn.ChildByFieldName("property"); p == nil || p.Content(src) != "forEach" {
		return none, false
	}
	listing := fn.ChildByFieldName("object")
	if listing == nil || listing.Type() != nodeCallExpression {
		return none, false
	}
	readdir, readArgs := listing.ChildByFieldName("function"), listing.ChildByFieldName("arguments")
	if readdir == nil || readArgs == nil || readdir.Type() != nodeMemberExpression || readArgs.NamedChildCount() != 1 {
		return none, false
	}
	if p := readdir.ChildByFieldName("property"); p == nil || p.Content(src) != "readdirSync" {
		return none, false
	}
	dirExpr := readArgs.NamedChild(0)
	dir, ok := dirs[dirExpr.Content(src)]
	if dirExpr.Type() != goNodeIdentifier || !ok {
		if dir, ok = nodeModuleDir(dirExpr, src); !ok {
			return none, false
		}
	}
	cb := args.NamedChild(0)
	if cb.Type() != nodeFunctionExpression && cb.Type() != nodeArrowFunction {
		return none, false
	}
	params, body := cb.ChildByFieldName("parameters"), cb.ChildByFieldName("body")
	if params == nil || body == nil || body.Type() != nodeStatementBlock || params.NamedChildCount() == 0 || params.NamedChild(0).Type() != goNodeIdentifier {
		return none, false
	}
	file := params.NamedChild(0).Content(src)
	locals := nodeBlockDeclarations(body, src)
	if !nodeLoadsListedFile(body, src, file, dirExpr.Content(src), dir, locals) {
		return none, false
	}
	var found nodeDirectoryGetter
	nodeEachNamedChild(body, func(stmt *sitter.Node) {
		if found.site != nil || stmt.Type() != nodeExpressionStatement || stmt.NamedChildCount() == 0 {
			return
		}
		call := stmt.NamedChild(0)
		callee, callArgs := call.ChildByFieldName("function"), call.ChildByFieldName("arguments")
		if call.Type() != nodeCallExpression || callee == nil || callArgs == nil || callee.Content(src) != nodeObjectDefineProperty || callArgs.NamedChildCount() != 3 {
			return
		}
		if !isNodeExportsObject(callArgs.NamedChild(0).Content(src)) || callArgs.NamedChild(2).Type() != nodeObjectLiteral {
			return
		}
		ext, ok := nodeBaseNameOf(locals[callArgs.NamedChild(1).Content(src)], src, file)
		if callArgs.NamedChild(1).Type() != goNodeIdentifier || !ok {
			return
		}
		found = nodeDirectoryGetter{dir: dir, ext: ext, site: call}
	})
	return found, found.site != nil
}

// nodeBlockDeclarations maps the variables a block declares directly to their
// values.
func nodeBlockDeclarations(block *sitter.Node, src []byte) map[string]*sitter.Node {
	out := map[string]*sitter.Node{}
	nodeEachNamedChild(block, func(stmt *sitter.Node) {
		if stmt.Type() != nodeLexicalDeclaration && stmt.Type() != nodeVariableDeclaration {
			return
		}
		nodeEachNamedChild(stmt, func(d *sitter.Node) {
			name, value := d.ChildByFieldName("name"), d.ChildByFieldName("value")
			if d.Type() == nodeVariableDeclarator && name != nil && value != nil {
				out[name.Content(src)] = value
			}
		})
	})
	return out
}

// nodeBaseNameOf reads `path.basename(file, '.js')` and returns its extension.
func nodeBaseNameOf(expr *sitter.Node, src []byte, file string) (string, bool) {
	if expr == nil || expr.Type() != nodeCallExpression {
		return "", false
	}
	fn, args := expr.ChildByFieldName("function"), expr.ChildByFieldName("arguments")
	if fn == nil || args == nil || fn.Type() != nodeMemberExpression || args.NamedChildCount() != 2 {
		return "", false
	}
	if p := fn.ChildByFieldName("property"); p == nil || p.Content(src) != "basename" {
		return "", false
	}
	if a := args.NamedChild(0); a.Type() != goNodeIdentifier || a.Content(src) != file {
		return "", false
	}
	if ext := args.NamedChild(1); ext.Type() == nodeStringNode {
		if e := unquoteNodeString(ext.Content(src)); strings.HasPrefix(e, ".") {
			return e, true
		}
	}
	return "", false
}

// nodeLoadsListedFile reports a require in the loop body, its nested
// functions included, of the directory joined with the listed file: written
// inline or through a variable the body declares (`var loc =
// path.resolve(parsersDir, filename)`).
func nodeLoadsListedFile(body *sitter.Node, src []byte, file, dirName, dir string, locals map[string]*sitter.Node) bool {
	joinsFile := func(expr *sitter.Node) bool {
		args, ok := nodePathCall(expr, src)
		if !ok || len(args) != 2 || args[1].Type() != goNodeIdentifier || args[1].Content(src) != file {
			return false
		}
		if args[0].Content(src) == dirName {
			return true
		}
		d, ok := nodeModuleDir(args[0], src)
		return ok && d == dir
	}
	found := false
	var walk func(n *sitter.Node)
	walk = func(n *sitter.Node) {
		if found {
			return
		}
		if n.Type() == nodeCallExpression {
			fn, args := n.ChildByFieldName("function"), n.ChildByFieldName("arguments")
			if fn != nil && args != nil && fn.Type() == goNodeIdentifier && fn.Content(src) == "require" && args.NamedChildCount() == 1 {
				spec := args.NamedChild(0)
				if spec.Type() == goNodeIdentifier {
					spec = locals[spec.Content(src)]
				}
				if spec != nil && joinsFile(spec) {
					found = true
					return
				}
			}
		}
		for i := 0; i < int(n.NamedChildCount()); i++ {
			walk(n.NamedChild(i))
		}
	}
	walk(body)
	return found
}

// nodeDirectoryExportNames lists the exports the loop defines for the module
// at file: the base name of each file of the directory with the extension.
func nodeDirectoryExportNames(file string, g nodeDirectoryGetter) []string {
	entries, err := os.ReadDir(filepath.Join(filepath.Dir(file), filepath.FromSlash(g.dir)))
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), g.ext) {
			continue
		}
		if name := strings.TrimSuffix(e.Name(), g.ext); name != "" {
			out = append(out, name)
		}
	}
	return out
}

// directoryGetter returns the module's directory of getter-defined exports,
// read on first use.
func (m *nodeShapeModule) directoryGetter() (nodeDirectoryGetter, bool) {
	if m.dirGetter == nil {
		g, ok := nodeDirectoryGetterOf(m.topLevel(), m.src)
		m.dirGetter = &g
		if !ok {
			m.dirGetter.site = nil
		}
	}
	return *m.dirGetter, m.dirGetter.site != nil
}

// directoryExport is the module the export name of m loads through its
// directory getters, nil when m has none or the directory holds no such file.
func (s *NodeShapes) directoryExport(m *nodeShapeModule, name string) *nodeShapeModule {
	g, ok := m.directoryGetter()
	if !ok || name == "" || name == nodeDefaultExport || strings.ContainsAny(name, `/\`) {
		return nil
	}
	target := filepath.Join(filepath.Dir(m.path), filepath.FromSlash(g.dir), name+g.ext)
	if info, err := os.Stat(target); err != nil || info.IsDir() {
		return nil
	}
	return s.module(target)
}
