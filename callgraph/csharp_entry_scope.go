// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"slices"
	"strings"
	"unicode"

	sitter "github.com/smacker/go-tree-sitter"
)

// C# entry points and callbacks no attribute, base type or registration call
// names: methods the runtime finds by their signature, and method groups
// handed to a delegate (X += OnX, Task.Run(Work), new Timer(Tick)).

// csharpSignatureEntryMark recognizes a method its caller finds by name and
// signature: convention middleware, the Startup class, an AWS Lambda handler,
// a MAUI program, a McMaster command and an event handler a designer file or
// a markup file wires by name.
func csharpSignatureEntryMark(decl *FunctionDecl, analysis *FileAnalysis) (EntryMark, bool) {
	if decl.FunctionType != "method" || decl.Abstract || decl.ID.Type == "" {
		return EntryMark{}, false
	}
	types := make([]string, len(decl.Parameters))
	for i := range decl.Parameters {
		written := decl.Parameters[i].Type
		types[i] = written[strings.LastIndex(written, csharpSeparator)+1:]
	}
	first, last := "", ""
	if len(types) > 0 {
		first, last = types[0], types[len(types)-1]
	}
	name, owner := BaseFunctionName(decl.ID.Name), decl.ID.Type[strings.LastIndex(decl.ID.Type, csharpSeparator)+1:]
	public := decl.Visibility == "public"
	framework, rule := "", ""
	switch {
	case public && !decl.Static && (name == "Invoke" || name == "InvokeAsync") && first == "HttpContext":
		framework, rule = "aspnetcore", "aspnetcore/middleware"
	case public && strings.HasPrefix(owner, "Startup") && strings.HasPrefix(name, "Configure") && csharpStartupParameters[first]:
		framework, rule = "aspnetcore", "aspnetcore/startup"
	case public && len(types) <= 2 && last == "ILambdaContext":
		framework, rule = "aws-lambda", "aws-lambda/context-handler"
	case decl.Static && name == "CreateMauiApp":
		framework, rule = "maui", "maui/program"
	case (name == "OnExecute" || name == "OnExecuteAsync") && slices.Contains(analysis.WildcardImports, "McMaster.Extensions.CommandLineUtils"):
		framework, rule = "mcmaster-commandline", "mcmaster/on-execute"
	case len(types) == 2 && (first == "object" || first == "object?") && strings.HasSuffix(last, "EventArgs"):
		// An event handler: a library declares them too, so it has no rule.
		framework = "dotnet-events"
	default:
		return EntryMark{}, false
	}
	return EntryMark{Kind: RootKindFrameworkEntry, Rule: rule, Framework: framework}, true
}

var csharpStartupParameters = map[string]bool{
	"IServiceCollection": true, "IApplicationBuilder": true, "IAppBuilder": true, "ContainerBuilder": true,
	"IWebHostEnvironment": true, "IFunctionsHostBuilder": true,
}

// csharpObjectMethods are the members of object, and Dispose, a type
// overrides for its own callers.
var csharpObjectMethods = map[string]bool{
	"ToString": true, "Equals": true, "GetHashCode": true, "Finalize": true, "Dispose": true, "DisposeAsync": true,
}

// csharpPlainTypes are the base class library types whose members the
// application's own code calls, so overriding one says nothing about a
// framework.
var csharpPlainTypes = map[string]bool{
	"Exception": true, "ApplicationException": true, "SystemException": true, "Attribute": true, "EventArgs": true,
	"Comparer": true, "EqualityComparer": true, "StringComparer": true, "Collection": true, "KeyedCollection": true,
	"IDisposable": true, "IAsyncDisposable": true, "IEquatable": true, "IComparable": true, "IComparer": true,
	"IEqualityComparer": true, "IEnumerable": true, "IEnumerator": true, "ICloneable": true, "IFormattable": true,
}

// csharpOverrideEntryMark reports an override of a member of a type outside
// the application (Greeter.GreeterBase.SayHello, Stream.Read): the code that
// declares the member calls it. Like Java's @Override it occurs in libraries,
// so it has no rule.
func csharpOverrideEntryMark(decl *FunctionDecl, externals []string) (EntryMark, bool) {
	if !decl.csharpOverride || csharpObjectMethods[BaseFunctionName(decl.ID.Name)] {
		return EntryMark{}, false
	}
	for _, external := range externals {
		if !csharpPlainTypes[external[strings.LastIndex(external, csharpSeparator)+1:]] {
			return EntryMark{Kind: RootKindFrameworkEntry}, true
		}
	}
	return EntryMark{}, false
}

// csharpInertAttributes are the attributes that neither register a method
// nor hand it to anything: compiler, debugger and analyzer hints, and the
// markers of test code.
var csharpInertAttributes = map[string]bool{
	"Obsolete": true, "MethodImpl": true, "Conditional": true, "EditorBrowsable": true, "SuppressMessage": true,
	"UnconditionalSuppressMessage": true, "ExcludeFromCodeCoverage": true, "Pure": true, "DebuggerStepThrough": true,
	"DebuggerHidden": true, "DebuggerNonUserCode": true, "DebuggerStepperBoundary": true, "SecurityCritical": true,
	"SecuritySafeCritical": true, "SupportedOSPlatform": true, "UnsupportedOSPlatform": true, "CLSCompliant": true,
	"RequiresUnreferencedCode": true, "RequiresDynamicCode": true, "DynamicallyAccessedMembers": true,
	"SkipLocalsInit": true, "StackTraceHidden": true, "DoesNotReturn": true, "MemberNotNull": true, "MustUseReturnValue": true,
	"DllImport": true, "LibraryImport": true, "GeneratedCode": true, "CompilerGenerated": true, "AsyncStateMachine": true,
	"GeneratedRegex": true, "LoggerMessage": true, "Benchmark": true,
	"Fact": true, "Theory": true, "Test": true, "TestCase": true, "TestCaseSource": true, "TestMethod": true,
	"DataTestMethod": true, "SetUp": true, "TearDown": true, "OneTimeSetUp": true, "OneTimeTearDown": true,
	"TestInitialize": true, "TestCleanup": true, "ClassInitialize": true, "ClassCleanup": true,
	"AssemblyInitialize": true, "AssemblyCleanup": true,
}

// csharpRegistered reports a C# method carrying an attribute that may
// register it with something the catalog does not name.
func csharpRegistered(decl *FunctionDecl) bool {
	return isCSharpDeclaration(decl) && slices.ContainsFunc(decl.Annotations, func(name string) bool { return !csharpInertAttributes[name] })
}

// csharpMethodGroup is an expression that may name a method without calling
// it, and the methods it can denote. A file writes one for most arguments and
// few name a method the project declares, so it holds no more than the edge
// needs.
type csharpMethodGroup struct {
	owners                 []FunctionID
	raw                    string
	line, startCol, endCol int
}

// readMethodGroups collects the expressions that may hand a method over as a
// handler (Task.Run(Work), X += OnX). A name in lower case is a local or a
// field.
func (p *CSharpParser) readMethodGroups(expressions []*sitter.Node, src []byte, namespace, typePath string, variableTypes map[string]string, values *csharpValues, analysis *FileAnalysis) {
	for _, expression := range expressions {
		if expression == nil {
			continue
		}
		owners := csharpMethodGroupOwners(expression, src, namespace, typePath, variableTypes, values.memberTypes(), analysis)
		if len(owners) == 0 || !unicode.IsUpper([]rune(owners[0].Name)[0]) {
			continue
		}
		p.methodGroups = append(p.methodGroups, csharpMethodGroup{
			owners: owners, raw: expression.Content(src), line: int(expression.StartPoint().Row) + 1,
			startCol: int(expression.StartPoint().Column) + 1, endCol: int(expression.EndPoint().Column) + 1,
		})
	}
}

// takeMethodGroups returns the method groups read since the last call.
func (p *CSharpParser) takeMethodGroups() []csharpMethodGroup {
	groups := p.methodGroups
	p.methodGroups = nil
	return groups
}

// indexCSharpMethodGroups links the method groups of a declaration to every
// overload of the methods they name. A method a framework calls is a root of its own, and the
// code that registers it does not call it.
func (b *Builder) indexCSharpMethodGroups(graph *CallGraph, callerKey string, fn *FunctionDecl, idx dispatchIndexes) {
	for i := range fn.csharpMethodGroups {
		group := &fn.csharpMethodGroups[i]
		for _, owner := range group.owners {
			for _, key := range referencedOverloads(owner, idx.methodsByName) {
				if decl := graph.Functions[key]; decl.FunctionType != "method" || (decl.EntryKind != "" && decl.EntryRule != "") {
					continue
				}
				call := &FunctionCall{
					Callee: owner, Raw: group.raw, FilePath: fn.FilePath,
					Line: group.line, StartCol: group.startCol, EndCol: group.endCol, Reference: true,
				}
				idx.addCallerIndexed(graph.Callers, key, callerKey)
				recordCallEdgeResolution(graph, callerKey, key, EdgeKindExact, "", call)
			}
		}
	}
}

// csharpJobCalls are the calls whose type argument is the type of their
// lambda's parameter: BackgroundJob.Enqueue<Mailer>(m => m.Send()).
var csharpJobCalls = map[string]bool{
	"Enqueue": true, "Schedule": true, "AddOrUpdate": true, "ContinueJobWith": true, "ContinueWith": true,
}

// csharpTypeJobLambda types the parameter of a lambda such a call takes.
func csharpTypeJobLambda(lambda *sitter.Node, src []byte, types map[string]string) {
	call := lambda
	for i := 0; i < 3 && call != nil && call.Type() != csharpNodeInvocation; i++ {
		call = call.Parent()
	}
	if call == nil || call.Type() != csharpNodeInvocation || lambda.NamedChildCount() == 0 {
		return
	}
	name := call.ChildByFieldName("function")
	if name != nil && name.Type() == csharpNodeMemberAccess {
		name = name.ChildByFieldName("name")
	}
	if name == nil || name.Type() != csharpNodeGenericName {
		return
	}
	method, arguments := csharpChildByType(name, csharpNodeIdentifier), csharpChildByType(name, "type_argument_list")
	if method == nil || arguments == nil || arguments.NamedChildCount() != 1 || !csharpJobCalls[method.Content(src)] {
		return
	}
	parameter := strings.Trim(lambda.NamedChild(0).Content(src), "() ")
	if typ := csharpTypeName(arguments.NamedChild(0), src); typ != "" && isIdentifierText(parameter) {
		types[parameter] = typ
	}
}

func isIdentifierText(text string) bool { return callbackIdentifier.MatchString(text) }
