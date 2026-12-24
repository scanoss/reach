// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"testing"
)

const javaMainClass = "package app;\npublic class Main { public static void main(String[] a) { } }\n"

func javaCase(target string, files map[string]string) scopeCase {
	files["pom.xml"] = "<project/>"
	files["app/Main.java"] = javaMainClass
	return scopeCase{ecosystem: "java", parser: func() Parser { return NewJavaParser() }, target: target, files: files}
}

func csharpCase(target string, files map[string]string) scopeCase {
	files["Program.cs"] = "namespace Acme { public class Program { public static void Main(string[] a) { Setup.Go(); } } }\n"
	return scopeCase{ecosystem: ecosystemCSharp, parser: func() Parser { return NewCSharpParser() }, target: target, files: files}
}

// A framework builds and reads the types in an entry point's signature, and
// the types of their fields; a class no signature reaches stays dead.
func TestJavaTypesOfEntrySignaturesAreLive(t *testing.T) {
	t.Parallel()
	files := func(signature string) map[string]string {
		return map[string]string{
			"app/Users.java":   "package app;\nimport org.springframework.web.bind.annotation.*;\n@RestController\npublic class Users {\n@PostMapping(\"/u\")\npublic void add(" + signature + ") { }\n}\n",
			"app/User.java":    "package app;\nimport java.util.List;\npublic class User {\nprivate List<Address> homes;\n}\n",
			"app/Address.java": "package app;\npublic class Address {\npublic void setKey(String k) { Sink.sink(k); }\n}\n",
			"app/Sink.java":    "package app;\npublic class Sink { static void sink(String k) { } }\n",
		}
	}
	wantNoCallersRoot(t, javaCase("sink", files("java.util.List<User> users")).trace(t), "setKey")
	wantUnreachable(t, javaCase("sink", files("String name")).trace(t))
}

// A method reference is a call of every overload it may name.
func TestJavaMethodReferenceCallsItsMethod(t *testing.T) {
	t.Parallel()
	trace := javaCase("sink", map[string]string{
		"app/Main2.java": "package app;\npublic class Main2 {\npublic static void main(String[] a) { new Main2().go(); }\nvoid go() { java.util.List.of(1).forEach(this::each); }\nvoid each(Integer i) { Sink.sink(); }\n}\n",
		"app/Sink.java":  "package app;\npublic class Sink { static void sink() { } }\n",
	}).trace(t)
	wantChainThrough(t, trace, "each")
	if !slices.ContainsFunc(trace.Chains, func(c CallChain) bool { return c.RootKind == RootKindMain }) {
		t.Errorf("chains rooted at %v, want one from main", rootNames(trace))
	}
}

// A method group handed to a delegate, and the method a background job's
// lambda calls, run when the code that hands them over does.
func TestCSharpMethodGroupsAndJobs(t *testing.T) {
	t.Parallel()
	for name, body := range map[string]string{
		"argument":     "System.Threading.Tasks.Task.Run(Work);",
		"constructor":  "new System.Threading.Thread(Work).Start();",
		"subscription": "Changed += Work;",
		"field":        "new Ticker();",
		"job":          "BackgroundJob.Enqueue<Jobs>(j => j.Work());",
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			trace := csharpCase("Sink", map[string]string{
				"Setup.cs": "using Hangfire;\nnamespace Acme { public static class Setup { static event System.Action Changed; public static void Go() { " + body + " } public static void Work() { Crypto.Sink(); } } }\n",
				"Jobs.cs":  "namespace Acme { public class Ticker { System.Threading.Timer t = new System.Threading.Timer(Setup.Work); } public class Jobs { public void Work() { Crypto.Sink(); } } public static class Crypto { public static void Sink() { } } }\n",
			}).trace(t)
			wantChainThrough(t, trace, "Work")
			if !slices.ContainsFunc(trace.Chains, func(c CallChain) bool { return c.RootKind == RootKindMain }) {
				t.Errorf("chains rooted at %v, want one from Main", rootNames(trace))
			}
		})
	}
}

// Next to a program, an uncalled static method is dead unless an unknown
// attribute may register it or its project is built into a package.
func TestCSharpUncalledStaticMethods(t *testing.T) {
	t.Parallel()
	files := func(attribute, project string) map[string]string {
		return map[string]string{
			"Setup.cs":       "namespace Acme { public static class Setup { public static void Go() { } } }\n",
			"Lib/Lib.csproj": "<Project Sdk=\"Microsoft.NET.Sdk\"><PropertyGroup>" + project + "</PropertyGroup></Project>",
			"Lib/Api.cs":     "namespace Acme.Lib { public static class Api { " + attribute + " public static void Seal() { Crypto.Sink(); } } static class Crypto { public static void Sink() { } } }\n",
		}
	}
	wantUnreachable(t, csharpCase("Sink", files("", "")).trace(t))
	wantUnreachable(t, csharpCase("Sink", files("[Obsolete]", "")).trace(t))
	wantNoCallersRoot(t, csharpCase("Sink", files("[Registered]", "")).trace(t), "Seal")
	wantNoCallersRoot(t, csharpCase("Sink", files("", "<PackageId>Acme.Lib</PackageId>")).trace(t), "Seal")
}
