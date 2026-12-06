// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"os"
	"path/filepath"
	"testing"
)

// A function serverless.yml names as a handler is an entry point AWS Lambda
// calls, whatever the directory, and so is the module body of the file it
// names, also when the handler is a re-export; its other exports are not.
func TestLambdaConfig_ServerlessNode(t *testing.T) {
	t.Parallel()
	graph := parseInlineNodeProject(t, map[string]string{
		"package.json": `{"name": "todos", "dependencies": {"@aws-sdk/client-dynamodb": "3.0.0"}}`,
		"serverless.yml": `service: todos
provider:
  name: aws
  runtime: nodejs20.x
functions:
  create:
    handler: todos/create.create
    events:
      - httpApi: { path: /todos, method: post }
  hello:
    handler: handler.hello
  dynamic:
    handler: ${self:custom.handler}
  consumer:
    handler: reexport.consumer
  browse:
    handler: browse.hello
`,
		"browse.js":       "import puppeteer from 'puppeteer-core';\n\nexport const hello = async () => puppeteer.launch({});\n",
		"reexport.ts":     "export { default as consumer } from './todos/create';\n",
		"todos/create.js": "import { DynamoDBClient } from '@aws-sdk/client-dynamodb';\nconst client = new DynamoDBClient({});\nexport const create = async (event) => ({ statusCode: 201 });\nexport function validate(body) { return body; }\n",
		"handler.ts":      "export async function hello(event) { return { statusCode: 200 }; }\n",
		"lib/unused.js":   "import { DynamoDBClient } from '@aws-sdk/client-dynamodb';\nconst client = new DynamoDBClient({});\nexport const create = async () => null;\n",
	})
	got := frameworksByKey(graph)
	for _, key := range []string{"todos/create.create", "handler.hello", "todos/create.<module>", "reexport.<module>", "browse.<module>"} {
		if got[key] != lambdaFramework {
			t.Errorf("%s framework = %q, want %s (entries %v)", key, got[key], lambdaFramework, got)
		}
	}
	for _, key := range []string{"todos/create.validate", "lib/unused.create", "lib/unused.<module>"} {
		if fw, ok := got[key]; ok {
			t.Errorf("%s is an entry point of %q, want none", key, fw)
		}
	}
}

// Python handlers: a slashed path and a dotted module both name the file.
func TestLambdaConfig_ServerlessPython(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{
		"serverless.yml": `service: shop
functions:
  list:
    handler: todos/list.todo_list
  sign:
    handler: src.handlers.sign.run
`,
		"todos/list.py":        "import boto3\n\ndef todo_list(event, context):\n    return boto3.client('dynamodb')\n\ndef helper():\n    return 1\n",
		"src/handlers/sign.py": "import hashlib\n\ndef run(event, context):\n    return hashlib.sha256(b'x').hexdigest()\n",
	})
	checkRoutes(t, frameworksByName(graph), map[string]string{"todo_list": lambdaFramework, "run": lambdaFramework})
	checkNotEntries(t, graph, "helper")
}

// A SAM template's Handler is relative to the function's CodeUri, which
// Globals.Function supplies when the resource does not; CloudFormation tags
// (!Ref, !GetAtt) do not stop the template from being read, and a Java
// handler names no file.
func TestLambdaConfig_SAM(t *testing.T) {
	t.Parallel()
	graph := parseInlinePythonFiles(t, map[string]string{
		"template.yaml": `AWSTemplateFormatVersion: '2010-09-09'
Transform: AWS::Serverless-2016-10-31
Globals:
  Function:
    CodeUri: functions/
    Timeout: 3
Resources:
  HelloWorldFunction:
    Type: AWS::Serverless::Function
    Properties:
      CodeUri: hello_world/
      Handler: app.lambda_handler
      Role: !GetAtt Role.Arn
  OrderFunction:
    Type: AWS::Serverless::Function
    Properties:
      Handler: orders.handle
      Environment:
        Variables:
          TABLE: !Ref Orders
  JavaFunction:
    Type: AWS::Serverless::Function
    Properties:
      Handler: helloworld.App::handleRequest
  Orders:
    Type: AWS::DynamoDB::Table
`,
		"hello_world/app.py":  "import requests\n\nsession = requests.Session()\n\ndef lambda_handler(event, context):\n    return requests.get('https://x')\n\ndef unused():\n    return 1\n",
		"functions/orders.py": "import boto3\n\ndef handle(event, context):\n    return boto3.client('s3')\n",
		"other/app.py":        "import requests\n\nsession = requests.Session()\n\ndef lambda_handler(event, context):\n    return 1\n",
	})
	got := frameworksByKey(graph)
	for _, key := range []string{"app.hello_world.app.lambda_handler", "app.functions.orders.handle", "app.hello_world.app.<module>"} {
		if got[key] != lambdaFramework {
			t.Errorf("%s framework = %q, want %s (entries %v)", key, got[key], lambdaFramework, got)
		}
	}
	for _, key := range []string{"app.hello_world.app.unused", "app.other.app.lambda_handler", "app.other.app.<module>"} {
		if fw, ok := got[key]; ok {
			t.Errorf("%s is an entry point of %q, want none", key, fw)
		}
	}
}

func TestLambdaHandlerTargets(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		handler string
		want    []string
	}{
		{"handler.hello", []string{"/s/handler hello"}},
		{"src/handlers/x.run", []string{"/s/src/handlers/x run"}},
		{"pkg.mod.fn", []string{"/s/pkg.mod fn", "/s/pkg/mod fn"}},
		{"bootstrap", nil},
		{"com.acme.Handler::handleRequest", nil},
		{"${self:custom.h}", nil},
		{"handler.", nil},
		{"", nil},
	} {
		var got []string
		for _, h := range lambdaHandlerTargets("/s", tc.handler, lambdaRuleServerless) {
			got = append(got, h.file+" "+h.function)
		}
		if len(got) != len(tc.want) {
			t.Errorf("%q: targets %v, want %v", tc.handler, got, tc.want)
			continue
		}
		for i := range got {
			if got[i] != tc.want[i] {
				t.Errorf("%q: targets %v, want %v", tc.handler, got, tc.want)
			}
		}
	}
}

// The Lambda runtimes' own handler shapes: a Java RequestHandler, the
// function a Go program passes to lambda.Start, and a Python handler or route
// Powertools for AWS Lambda decorates.
func TestEntryFramework_LambdaRuntimes(t *testing.T) {
	t.Parallel()
	java := `package example;

import com.amazonaws.services.lambda.runtime.Context;
import com.amazonaws.services.lambda.runtime.RequestHandler;

public class Handler implements RequestHandler<String, String> {
    public String handleRequest(String input, Context context) { return input; }
    String helper() { return null; }
}
`
	if got := javaEntryFramework(t, java, "handleRequest"); got != lambdaFramework {
		t.Errorf("Java handleRequest framework = %q, want %s", got, lambdaFramework)
	}
	if got := javaEntryFramework(t, java, "helper"); got != "" {
		t.Errorf("Java helper framework = %q, want none", got)
	}

	path := filepath.Join(t.TempDir(), "main.go")
	src := "package main\n\nimport \"github.com/aws/aws-lambda-go/lambda\"\n\nfunc handle() error { return nil }\n\nfunc main() { lambda.Start(handle) }\n"
	if err := os.WriteFile(path, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	analysis, err := NewGoParser().ParseFile(path, "example.com/app")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ref := range analysis.EntryRefs {
		found = found || (ref.Function.Name == "handle" && ref.Mark.Framework == lambdaFramework)
	}
	if !found {
		t.Errorf("lambda.Start(handle) records no aws-lambda entry: %+v", analysis.EntryRefs)
	}

	graph := parseInlinePythonFiles(t, map[string]string{
		"app.py": `from aws_lambda_powertools import Logger
from aws_lambda_powertools.event_handler import APIGatewayRestResolver

logger = Logger()
app = APIGatewayRestResolver()

@app.get("/todos")
def get_todos():
    return []

@logger.inject_lambda_context
def lambda_handler(event, context):
    return app.resolve(event, context)

def helper():
    return 1
`,
	})
	checkRoutes(t, frameworksByName(graph), map[string]string{"get_todos": "aws-lambda-powertools", "lambda_handler": "aws-lambda-powertools"})
	checkNotEntries(t, graph, "helper")
}
