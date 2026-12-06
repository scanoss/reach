// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"
)

// AWS Lambda handlers a deploy config names: a function of the Serverless
// Framework's serverless.yml (functions.<name>.handler) or an AWS SAM
// template (an AWS::Serverless::Function's Handler, under its CodeUri).
// Lambda calls the function; no call in the code leads to it.

const (
	lambdaFramework       = "aws-lambda"
	lambdaRuleServerless  = "aws-lambda/serverless.yml"
	lambdaRuleSAM         = "aws-lambda/sam"
	samFunctionType       = "AWS::Serverless::Function"
	lambdaConfigWalkLimit = 12
)

// lambdaHandler is one handler a config declares: the source file, as an
// absolute path without its extension, and the function it exports.
type lambdaHandler struct {
	file     string
	function string
	rule     string
}

// lambdaConfigs caches the handlers the configs in each directory declare.
var lambdaConfigs sync.Map // dir -> []lambdaHandler

// lambdaHandlerMarks returns the functions of filePath that a serverless.yml
// or SAM template in its directory or above declares as Lambda handlers,
// with their marks. The module body of such a file is one too, under
// moduleInitMethodName: Lambda loads the module before the first call, also
// when the handler is a re-export. The handler path must name this very file, so a config
// above the scanned tree can only match a file it really deploys. The walk
// stops at a repository root.
func lambdaHandlerMarks(filePath string) map[string]EntryMark {
	file := strings.TrimSuffix(filePath, filepath.Ext(filePath))
	var out map[string]EntryMark
	dir := filepath.Dir(filePath)
	for range lambdaConfigWalkLimit {
		for _, handler := range lambdaHandlersIn(dir) {
			if handler.file != file {
				continue
			}
			if out == nil {
				out = make(map[string]EntryMark)
			}
			mark := EntryMark{Kind: RootKindFrameworkEntry, Rule: handler.rule, Framework: lambdaFramework}
			out[handler.function] = mark
			if _, ok := out[moduleInitMethodName]; !ok {
				out[moduleInitMethodName] = mark
			}
		}
		if lambdaRepositoryRoot(dir) || filepath.Base(dir) == "node_modules" {
			break
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return out
}

// lambdaRepositoryRoot reports whether dir is the root of a git checkout.
func lambdaRepositoryRoot(dir string) bool {
	_, err := os.Stat(filepath.Join(dir, ".git"))
	return err == nil
}

// lambdaHandlersIn reads the serverless.yml and SAM template of dir.
func lambdaHandlersIn(dir string) []lambdaHandler {
	if cached, ok := lambdaConfigs.Load(dir); ok {
		return cached.([]lambdaHandler)
	}
	var handlers []lambdaHandler
	for _, name := range []string{"serverless.yml", "serverless.yaml"} {
		if root := readYAMLDocument(filepath.Join(dir, name)); root != nil {
			handlers = append(handlers, serverlessHandlers(dir, root)...)
		}
	}
	for _, name := range []string{"template.yaml", "template.yml"} {
		if root := readYAMLDocument(filepath.Join(dir, name)); root != nil {
			handlers = append(handlers, samHandlers(dir, root)...)
		}
	}
	lambdaConfigs.Store(dir, handlers)
	return handlers
}

// serverlessHandlers lists functions.<name>.handler, relative to the
// service directory.
func serverlessHandlers(dir string, root *yaml.Node) []lambdaHandler {
	var out []lambdaHandler
	functions := yamlField(root, "functions")
	if functions == nil || functions.Kind != yaml.MappingNode {
		return nil
	}
	for i := 1; i < len(functions.Content); i += 2 {
		handler := yamlScalar(yamlField(functions.Content[i], "handler"))
		out = append(out, lambdaHandlerTargets(dir, handler, lambdaRuleServerless)...)
	}
	return out
}

// samHandlers lists the Handler of each AWS::Serverless::Function, relative
// to its CodeUri; Globals.Function supplies either when the resource does
// not set it.
func samHandlers(dir string, root *yaml.Node) []lambdaHandler {
	resources := yamlField(root, "Resources")
	if resources == nil || resources.Kind != yaml.MappingNode {
		return nil
	}
	globals := yamlField(yamlField(root, "Globals"), "Function")
	globalHandler := yamlScalar(yamlField(globals, "Handler"))
	globalCodeURI := yamlScalar(yamlField(globals, "CodeUri"))
	var out []lambdaHandler
	for i := 1; i < len(resources.Content); i += 2 {
		resource := resources.Content[i]
		if yamlScalar(yamlField(resource, "Type")) != samFunctionType {
			continue
		}
		properties := yamlField(resource, "Properties")
		handler := yamlScalar(yamlField(properties, "Handler"))
		if handler == "" {
			handler = globalHandler
		}
		codeURI := globalCodeURI
		if node := yamlField(properties, "CodeUri"); node != nil {
			codeURI = yamlScalar(node)
		}
		if strings.Contains(codeURI, "://") {
			continue
		}
		out = append(out, lambdaHandlerTargets(filepath.Join(dir, filepath.FromSlash(codeURI)), handler, lambdaRuleSAM)...)
	}
	return out
}

// lambdaHandlerTargets reads a handler string, "path/to/file.function", as
// the file and function it names under base. A Python handler may spell the
// module with dots (pkg.module.function), so a dotted module part also
// counts as a path. A handler built from variables or naming a Java class
// method (pkg.Class::method) names no file this resolver can check.
func lambdaHandlerTargets(base, handler, rule string) []lambdaHandler {
	if handler == "" || strings.Contains(handler, "${") || strings.Contains(handler, "::") {
		return nil
	}
	cut := strings.LastIndex(handler, ".")
	if cut <= 0 || cut == len(handler)-1 {
		return nil
	}
	module, function := handler[:cut], handler[cut+1:]
	out := []lambdaHandler{{file: filepath.Join(base, filepath.FromSlash(module)), function: function, rule: rule}}
	if strings.Contains(module, ".") && !strings.Contains(module, "/") {
		dotted := strings.ReplaceAll(module, ".", "/")
		out = append(out, lambdaHandler{file: filepath.Join(base, filepath.FromSlash(dotted)), function: function, rule: rule})
	}
	return out
}

// readYAMLDocument parses a YAML file into its root mapping, nil when the
// file is missing or is not a mapping. Nodes keep CloudFormation's local tags
// (!Ref, !Sub) instead of failing on them.
func readYAMLDocument(path string) *yaml.Node {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	var doc yaml.Node
	if yaml.Unmarshal(data, &doc) != nil || doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return nil
	}
	if root := doc.Content[0]; root.Kind == yaml.MappingNode {
		return root
	}
	return nil
}

// yamlField returns the value of key in a mapping node, nil when absent.
func yamlField(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

// yamlScalar returns a scalar node's value, "" for anything else.
func yamlScalar(node *yaml.Node) string {
	if node == nil || node.Kind != yaml.ScalarNode {
		return ""
	}
	return node.Value
}
