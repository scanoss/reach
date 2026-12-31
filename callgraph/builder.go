// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"cmp"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/rs/zerolog/log"

	"github.com/scanoss/reach/callgraph/contracts"
	"github.com/scanoss/reach/perf"
	"github.com/scanoss/reach/skip"
)

const (
	ownerTypeInterface = "interface"
	ownerTypeClass     = "class"
	// ownerTypeType is the FunctionDecl.OwnerType value for a declaration
	// owned by a non-class type (a Go struct/interface method receiver, a
	// Rust impl block's type) — shared across parsers instead of each
	// repeating the "type" literal (surfaced by goconst, PR #310 phase-2
	// review cache-invalidation pass).
	ownerTypeType  = "type"
	javaStringType = "String"
	// ecosystemPython is the ecosystem identifier for Python callgraphs.
	// Used to gate Python-specific dispatch (e.g. expandPythonSubclassDispatch).
	ecosystemPython = "python"
	// ecosystemRuby is the ecosystem identifier for Ruby callgraphs. Used to
	// gate the public-constant export resolution, which is Ruby-specific.
	ecosystemRuby = "ruby"
	// ecosystemRust is the ecosystem identifier for Rust callgraphs. Used to
	// gate the same-typed-method merge, which is Rust-specific.
	ecosystemRust = "rust"
	// ecosystemNode is the ecosystem the Node KBs declare.
	ecosystemNode = "node"
	// ecosystemC is the ecosystem identifier for C callgraphs.
	ecosystemC = "c"
)

// Parser extracts function declarations, calls, and imports from source files
// in a language-specific way. Each supported language implements this interface.
type Parser interface {
	// ParseDirectory parses all relevant source files in dir.
	// packagePath is the canonical namespace (Go import path, Java package, etc.).
	ParseDirectory(dir string, packagePath string) ([]*FileAnalysis, error)
	// SubPackagePath constructs a child package path from parent + directory name.
	SubPackagePath(parentPath, dirName string) string
	// PackageSeparator returns the separator used in package paths ("/" for Go/Node, "." for Java).
	PackageSeparator() string
}

// SelectiveParser is implemented by parsers that can skip a directory's
// files before reading them. The builder uses it when a package lists its
// IncludeFiles, so an unlisted file costs nothing; other parsers parse the
// whole directory and the builder drops the unlisted analyses.
type SelectiveParser interface {
	// ParseDirectorySelected is ParseDirectory limited to the files keep
	// accepts, by absolute path. A nil keep accepts every file.
	ParseDirectorySelected(dir string, packagePath string, keep func(path string) bool) ([]*FileAnalysis, error)
}

// directoryFileSplitter is a parser whose directory parse is the concatenation,
// in order, of the parses of its files against context shared by the whole
// directory, so a directory's files can be parsed concurrently.
type directoryFileSplitter interface {
	// SplitDirectory lists the files of dir the directory parse would read,
	// limited to keep when non-nil, and the context they share.
	SplitDirectory(dir string, keep func(path string) bool) (files []string, shared any, err error)
	// ParseSplitFiles parses files of dir against shared.
	ParseSplitFiles(dir, packagePath string, files []string, shared any) []*FileAnalysis
}

// ParserCloner is implemented by parsers that can produce an independent
// instance of themselves for concurrent use. tree-sitter parsers are not
// reentrant, so parallel source parsing requires one parser per worker; a
// parser that does not implement this interface is used serially.
type ParserCloner interface {
	CloneParser() Parser
}

// PackageDir associates a filesystem directory with its package/module path.
type PackageDir struct {
	Dir                  string // Absolute filesystem path
	ImportPath           string // Package/module path (e.g., "crypto/aes" or "javax.crypto")
	DistributionName     string // Dependency coordinate when it differs from ImportPath (Python only)
	Version              string // Dependency version when applicable (e.g., "1.2.3")
	CompiledArtifactPath string // Absolute path to a compiled artifact for type-only resolution
	// ExcludeDirs are absolute directories the walk must not descend into while
	// analyzing THIS package. A workspace whose members live under the root — an
	// npm workspace, unlike a Cargo virtual manifest — needs the root walked for
	// its own source while each member is walked once, as its own package. Without
	// it the root walk re-parses every member under a second import path, and one
	// function acquires two identities.
	ExcludeDirs []string
	// IncludeFiles, when non-nil, limits parsing to these absolute files
	// under Dir. The walk still passes through their parent directories, so
	// each keeps the import path a whole walk gives it. A Go dependency lists
	// the files of its imported packages, and a Python distribution sharing a
	// namespace directory the files it installed.
	IncludeFiles []string
}

// Builder constructs a CallGraph from multiple packages using a language-specific parser.
type Builder struct {
	parser       Parser
	typeResolver TypeResolver
	skipMatcher  skip.SkipMatcher // directory walk plus per-file generated-stub policy
	// excludeDirs holds the current package's ExcludeDirs for the duration of its
	// walk. It is per-package state, which is safe ONLY because
	// BuildFromDirectories analyzes packages sequentially; parallelism lives
	// inside a package, not across them. TestBuilder_PackageExcludeDirs pins the
	// behavior this depends on.
	excludeDirs map[string]struct{}
	// packageRoot is the current package's cleaned Dir, held for the same
	// per-package duration as excludeDirs so subImportPath can tell a layout
	// directory directly under the root from a nested one of the same name.
	packageRoot string
	// pythonProjectRoots are the nested Python project directories of the
	// current project-local package (see discoverPythonProjectRoots).
	pythonProjectRoots map[string]struct{}
	// nodePackageDirs maps each Node package of the build, by import path, to
	// its directory, for linkNodePackageCalls.
	nodePackageDirs map[string]string
	// nodeRelativeLoaders holds the Node files of the build that require or
	// re-export a relative module at their top level, for
	// recordNodePackageExports.
	nodeRelativeLoaders map[string]bool
	// nodeSourceFiles holds every Node file the build parsed, for
	// recordNodePackageExports.
	nodeSourceFiles map[string]bool
	// pythonDependencyNames are the top-level module names of the build's
	// versioned (dependency) packages, which a vendored project may not claim.
	pythonDependencyNames map[string]bool
	// ecosystem identifies which contract KB of the installed source to load during BuildFromDirectories.
	// Defaults to "java" for backward compatibility with NewBuilder.
	ecosystem string
	// kb, when set, replaces the installed source's KB for the build's
	// ecosystem, so a test can build with a KB of its own.
	kb *contracts.KnowledgeBase
	// cppBuild accumulates the C++ facts resolveCPPCalls reads across files,
	// while a C++ build merges its files.
	cppBuild *cppBuildFacts
	// cNonFunctions accumulates, while a C or C++ build merges its files,
	// every name a file declares as something other than a function: a
	// reference to one the graph does not declare is no address-taken
	// function.
	cNonFunctions map[string]bool
	// pythonReExports accumulates every package's `__init__.py` re-exports
	// discovered during Phase 1 source parsing (addAnalyses), keyed by the
	// owning package's dotted path, then by symbol name -> origin module
	// dotted path. Reset at the start of each BuildFromDirectories call.
	// Python-only; consumed once by applyPythonReExports at the end of
	// Phase 1.
	pythonReExports map[string]map[string]string
	// packageImportPath is the current package's ImportPath, held for the
	// same per-package duration as packageRoot.
	packageImportPath string
	// pythonModules is the dotted path of every Python module parsed in this
	// build, and pythonRootedAnalyses the project-local analyses under each
	// non-empty root module. Python-only; consumed once by
	// qualifyPythonProjectImports at the end of Phase 1.
	pythonModules        map[string]bool
	pythonRootedAnalyses map[string][]*FileAnalysis
	// pythonInitImports are the names every parsed `__init__.py` imports,
	// resolved into graph.PythonPublicPaths at the end of Phase 1.
	pythonInitImports []pythonInitImport
	// pythonModuleImports are the names every parsed module imports with a
	// from-import, `__init__.py` files included, resolved into
	// graph.pythonImportedNames.
	pythonModuleImports []pythonInitImport
	// pythonProjectAnalyses are the project's own Python files, read for the
	// exports once every package is parsed.
	pythonProjectAnalyses []*FileAnalysis
	// pythonClasses indexes the Python classes of the build and their
	// methods, built once every package is parsed (finishPythonBuild); nil
	// for other ecosystems.
	pythonClasses *pythonClassIndex
	// artifactGraph is the resolved dependency graph (artifact -> direct
	// dependencies) set by SetArtifactDependencies; nil when unknown.
	artifactGraph map[string][]string
	// artifacts records which artifact declares each type, for the build in
	// progress; currentArtifact is the package being analyzed. Both reset
	// per BuildFromDirectories, and are safe for the same reason
	// excludeDirs is: packages are analyzed sequentially.
	artifacts       *artifactScope
	currentArtifact string
	// include is the current package's IncludeFiles, nil to parse its whole
	// tree. Per-package state, safe for the reason excludeDirs is.
	include *includeScope
}

// includeScope holds the files to keep, each directory holding one in
// parse, and in walk each of those plus every parent up to the package root,
// which the walk must pass through to reach them.
type includeScope struct {
	files map[string]bool
	parse map[string]bool
	walk  map[string]bool
}

func newIncludeScope(root string, files []string) *includeScope {
	if files == nil {
		return nil
	}
	root = filepath.Clean(root)
	scope := &includeScope{files: make(map[string]bool, len(files)), parse: make(map[string]bool), walk: map[string]bool{root: true}}
	for _, file := range files {
		file = filepath.Clean(file)
		scope.files[file] = true
		dir := filepath.Dir(file)
		scope.parse[dir] = true
		for ; dir != root && !scope.walk[dir]; dir = filepath.Dir(dir) {
			scope.walk[dir] = true
			if filepath.Dir(dir) == dir {
				break
			}
		}
	}
	return scope
}

// parsesDir reports whether the current package's walk parses dir.
func (b *Builder) parsesDir(dir string) bool {
	return b.include == nil || b.include.parse[filepath.Clean(dir)]
}

// pythonInitImport is one name a package's `__init__.py` binds with
// `from module import original [as local]`. root is the project root module
// the file was parsed under, empty for a dependency.
type pythonInitImport struct {
	pkg, local, module, original, root string
}

// slowParseNote is the parse time from which a directory is named in the
// phase timings.
const slowParseNote = 2 * time.Second

// NewBuilder creates a new call graph builder with the given parser.
// Uses the "java" ecosystem KB for backward compatibility.
// An optional TypeResolver can be set via SetTypeResolver for language-native
// type resolution (bytecode analysis, go/types, etc.).
func NewBuilder(parser Parser) *Builder {
	return NewBuilderForEcosystem("java", parser)
}

// NewBuilderForEcosystem creates a new call graph builder for the given ecosystem.
// The ecosystem string controls which contract KB of the installed source is loaded during
// BuildFromDirectories (e.g. "java", "python"). An empty or unknown ecosystem
// results in an empty KB (no contracts), which is valid and does not produce an error.
func NewBuilderForEcosystem(ecosystem string, parser Parser) *Builder {
	return &Builder{
		parser:      parser,
		ecosystem:   ecosystem,
		skipMatcher: skip.NewDefaultMatcher(),
	}
}

// SetSkipMatcher replaces the matcher used during source traversal.
// Pass the same matcher the scan uses so callgraph walks honor --exclude,
// --no-default-exclusions, and --include-tests. Directory walks and
// per-file generated-stub filtering both consult it.
func (b *Builder) SetSkipMatcher(matcher skip.SkipMatcher) {
	if matcher != nil {
		b.skipMatcher = matcher
	}
}

// SetTypeResolver configures the builder to use a language-specific type resolver
// after tree-sitter parsing. This enriches the call graph with full type information.
func (b *Builder) SetTypeResolver(resolver TypeResolver) {
	b.typeResolver = resolver
}

// SetArtifactDependencies gives the builder the resolved dependency graph,
// keyed by dependency coordinate (PackageDir.DistributionName, or ImportPath
// when that is empty). A name_only dispatch guess then links only to a class
// whose artifact can compile against the receiver's type; without it, only a
// class of the receiver's own artifact or of the project.
func (b *Builder) SetArtifactDependencies(graph map[string][]string) {
	b.artifactGraph = graph
}

// PackageSeparator exposes the parser's package separator for use by the tracer.
func (b *Builder) PackageSeparator() string {
	return b.parser.PackageSeparator()
}

// BuildFromDirectories analyzes source files and builds a call graph.
//
// Two-phase approach for performance:
//   - packages: get full source parsing (user code + deps with findings)
//   - typeOnlyPackages: used only for bytecode type indexing (no source parsing),
//     preserving type resolution accuracy for fluent chains across dependency boundaries
func (b *Builder) BuildFromDirectories(packages, typeOnlyPackages []PackageDir) (*CallGraph, error) {
	buildStart := time.Now()
	graph := &CallGraph{
		Functions:                make(map[string]*FunctionDecl),
		Callers:                  make(map[string][]string),
		EdgeResolutions:          make(map[string]EdgeResolution),
		ProjectDeclaredTypes:     make(map[string]bool),
		ProjectDeclaredFunctions: make(map[string]bool),
	}

	// Phase 1: Parse source files only for packages that need full analysis
	sourceParseStart := time.Now()
	parseSpan := perf.Start("callgraph.build.parse")
	b.resetPythonBuildState()
	b.pythonDependencyNames = pythonDependencyTopLevelNames(packages)
	b.nodePackageDirs = nodePackageDirs(b.ecosystem, packages)
	b.nodeRelativeLoaders = nil
	b.nodeSourceFiles = nil
	b.artifacts = newArtifactScopeFor(b.ecosystem, b.artifactGraph)
	graph.artifacts = b.artifacts
	log.Info().Int("packages", len(packages)).Msg("Parsing source files for call graph")
	b.cppBuild = nil
	b.cNonFunctions = map[string]bool{}
	if b.ecosystem == ecosystemCPP {
		b.cppBuild = newCPPBuildFacts()
	}
	b.analyzePackages(packages, graph)
	if b.ecosystem == ecosystemCPP {
		b.resolveCPPCalls(graph, b.cppContractKB())
		b.cppBuild = nil
		markCPPProjectLocalCalls(graph)
	}
	if b.ecosystem == ecosystemRuby {
		resolveRubyReceiverTypes(graph)
		resolveRubyRequires(graph)
		resolveRubyLocalCalls(graph)
		resolveRubyDynamicDispatch(graph)
		graph.RubyExports = resolveRubyExports(graph)
	}
	if b.ecosystem == ecosystemPython {
		b.finishPythonBuild(graph)
	}
	if b.ecosystem == ecosystemCSharp {
		reanchorGuessedCSharpOwners(graph)
		resolveCSharpOptionalCalls(graph)
		keepDeclaredCSharpBaseCalls(graph)
	}
	if b.ecosystem == ecosystemJava {
		reanchorGuessedJavaOwners(graph)
		graph.ServiceProviders = b.collectJavaServiceProviders(packages)
	}
	resolveEntryRefs(graph, b.pythonRootModules())
	if provider, ok := b.parser.(publicTypePathProvider); ok {
		graph.PublicTypePaths = provider.PublicTypePaths()
	}
	if provider, ok := b.parser.(publicPathProvider); ok {
		paths, globs := provider.PublicPaths()
		graph.RustExports = rustExports(graph.Functions, paths, globs)
	}
	parseSpan.End()
	sourceParseDuration := time.Since(sourceParseStart)

	log.Info().Int("functions", len(graph.Functions)).Msg("Source parsing complete, building caller index")

	// When the type resolver can preload bytecode/platform hierarchy before
	// caller indexing (Java), do so now so dispatch expansion sees the full
	// supertype graph and avoids false name_only fan-out on external bases.
	var typeResolutionDuration time.Duration
	var finishTypeResolution func(*CallGraph) error
	type preparedTypeResolver interface {
		PrepareTypes(graph *CallGraph, sourceRoots []PackageDir) (func(*CallGraph) error, error)
	}
	if preloader, ok := b.typeResolver.(preparedTypeResolver); ok {
		allPackages := make([]PackageDir, 0, len(packages)+len(typeOnlyPackages))
		allPackages = append(allPackages, packages...)
		allPackages = append(allPackages, typeOnlyPackages...)
		log.Info().Int("typePackages", len(allPackages)).Msg("Preloading type hierarchy from bytecode")
		typeSpan := perf.Start("callgraph.build.type_resolution_preload")
		var prepErr error
		finishTypeResolution, prepErr = preloader.PrepareTypes(graph, allPackages)
		typeResolutionDuration += typeSpan.End()
		if prepErr != nil {
			if strictResolver, ok := b.typeResolver.(StrictResolver); ok && strictResolver.StrictFailure() {
				return nil, fmt.Errorf("type resolver failed: %w", prepErr)
			}
			log.Warn().Err(prepErr).Msg("Type resolver preload encountered errors (continuing with partial resolution)")
		}
	}

	// Build the reverse caller index (includes interface dispatch and fluent fallback)
	callerIndexStart := time.Now()
	perf.Time("callgraph.build.caller_index", func() { b.indexCallers(graph) })
	callerIndexDuration := time.Since(callerIndexStart)

	// Phase 2: Type resolution from bytecode — index ALL packages (including type-only)
	// so that fluent chain resolution has complete type information across all deps.
	if b.typeResolver != nil {
		if finishTypeResolution != nil {
			typeSpan := perf.Start("callgraph.build.type_resolution")
			err := finishTypeResolution(graph)
			typeResolutionDuration += typeSpan.End()
			if err != nil {
				if strictResolver, ok := b.typeResolver.(StrictResolver); ok && strictResolver.StrictFailure() {
					return nil, fmt.Errorf("type resolver failed: %w", err)
				}
				log.Warn().Err(err).Msg("Type resolver encountered errors (continuing with partial resolution)")
			}
		} else if _, preloaded := b.typeResolver.(preparedTypeResolver); !preloaded {
			allPackages := make([]PackageDir, 0, len(packages)+len(typeOnlyPackages))
			allPackages = append(allPackages, packages...)
			allPackages = append(allPackages, typeOnlyPackages...)
			log.Info().Int("typePackages", len(allPackages)).Msg("Resolving types from bytecode")
			typeSpan := perf.Start("callgraph.build.type_resolution")
			err := b.typeResolver.ResolveTypes(graph, allPackages)
			typeResolutionDuration += typeSpan.End()
			if err != nil {
				if strictResolver, ok := b.typeResolver.(StrictResolver); ok && strictResolver.StrictFailure() {
					return nil, fmt.Errorf("type resolver failed: %w", err)
				}
				log.Warn().Err(err).Msg("Type resolver encountered errors (continuing with partial resolution)")
			}
		}
	}

	if b.ecosystem == ecosystemJava {
		reanchorGuessedJavaOwnersFromBytecode(graph)
		refineOverloadEdgesAfterTypes(graph)
		if typed := typeJavaChainLinks(graph); typed > 0 {
			log.Info().Int("typed", typed).Msg("Typed Java chain links from bytecode return types")
		}
	}

	// Resolve fluent chain calls using return type propagation (benefits from type resolver enrichment)
	fluentResolutionStart := time.Now()
	perf.Time("callgraph.build.fluent_return_types", func() { resolveFluentChainsByReturnType(graph) })
	fluentResolutionDuration := time.Since(fluentResolutionStart)

	// Post-build pass: infer semantic return types using the installed contracts KB.
	// This is language-agnostic — it operates on ReturnSources populated by parsers.
	// In v1, only the Java parser populates ReturnSources; for other ecosystems the
	// pass is a no-op since no function will have ReturnSources set.
	inferenceStart := time.Now()
	kbSpan := perf.Start("callgraph.build.kb_load")
	kb, err := b.kb, error(nil)
	if kb == nil {
		kb, err = contracts.ForEcosystem(b.ecosystem)
	}
	kbSpan.End()
	if err != nil {
		return nil, fmt.Errorf("callgraph: load embedded %s KB: %w", b.ecosystem, err)
	}
	// Fold values named across files before inference, so it sees "SHA-1"
	// where the source wrote MessageDigestAlgorithms.SHA_1.
	// Getters first: a constructor argument may itself name such a value.
	perf.Time("callgraph.build.constructor_getters", func() { foldConstructorGetters(graph) })
	if b.ecosystem == ecosystemJava {
		inheritJavaNamedValues(graph)
	}
	perf.Time("callgraph.build.named_values", func() { foldNamedValues(graph) })
	if b.ecosystem == ecosystemJava {
		// Then the sets of strings a getter, an enum accessor or a
		// concatenation yields over every construction the code holds.
		perf.Time("callgraph.build.java_value_sets", func() { foldJavaValueSets(graph) })
	}
	inferSpan := perf.Start("callgraph.build.infer_return_types")
	err = InferReturnTypes(graph, kb)
	inferSpan.End()
	if err != nil {
		return nil, fmt.Errorf("callgraph: infer return types: %w", err)
	}
	// Correct fluent-chain link callees using KB return-type propagation. Runs
	// after the KB is loaded so chains rooted at a library call (e.g.
	// Password.hash(p).addRandomSalt().withBcrypt()) resolve their intermediate
	// links through the contract KB instead of mis-guessing against wildcard
	// imports. resolveFluentChainsByReturnType (above) only propagates in-graph
	// return types and runs before the KB is available.
	b.resolveCalleesByContract(graph, kb)

	// Resolve single-argument pass-through dispatch: a call site whose
	// interface-typed parameter is used, unmodified, as the sole receiver of an
	// otherwise-ambiguous interface-dispatch call inside the callee's body.
	// When a caller of that callee passes a statically concrete argument (a
	// constructor call, or a call whose declared/inferred return type is
	// concrete), the ambiguity is resolvable FOR THAT CALLER even though the
	// dispatch call site itself is shared by every caller of the callee. Runs
	// after inference so both declared and KB-inferred return types are
	// available. See resolveParameterPassthroughDispatch for the full contract.
	perf.Time("callgraph.build.passthrough_dispatch", func() { resolveParameterPassthroughDispatch(graph) })
	// The package's exports are read with the shapes the value flow parsed:
	// what a parameter holds is known only from the call sites it recorded.
	var shapes *NodeShapes
	perf.Time("callgraph.build.node_value_flow", func() { shapes = b.linkNodeValueFlow(graph) })
	perf.Time("callgraph.build.node_package_exports", func() { b.recordNodePackageExports(graph, shapes) })
	if shapes != nil {
		shapes.Close()
	}
	finishNodePropertyReads(graph, kb)
	inferenceDuration := time.Since(inferenceStart)

	log.Info().
		Int("functions", len(graph.Functions)).
		Int("callees", len(graph.Callers)).
		Dur("source_parse_duration", sourceParseDuration).
		Dur("caller_index_duration", callerIndexDuration).
		Dur("type_resolution_duration", typeResolutionDuration).
		Dur("fluent_resolution_duration", fluentResolutionDuration).
		Dur("inference_duration", inferenceDuration).
		Dur("total_duration", time.Since(buildStart)).
		Msg("Built call graph")

	return graph, nil
}

// resolveCalleesByContract corrects call targets with the KB's return types:
// fluent-chain links, Python chains, and Go/C++/Node assigned-variable receivers.
func (b *Builder) resolveCalleesByContract(graph *CallGraph, kb *contracts.KnowledgeBase) {
	perf.Time("callgraph.build.fluent_contract", func() { resolveFluentChainCalleesByContract(graph, kb) })
	if b.ecosystem == ecosystemPython {
		perf.Time("callgraph.build.python_chains", func() {
			propagatePythonTypesThroughChains(graph, kb)
			b.reindexPythonRetypedCalls(graph)
			b.linkPythonContractCallbacks(graph, kb)
		})
	}
	perf.Time("callgraph.build.assigned_var_callees", func() {
		before := b.goCalleeSnapshot(graph)
		resolveGoAssignedVarCallees(graph, kb, b.ecosystem)
		resolveCPPDeducedReceiverCallees(graph, kb, b.ecosystem)
		resolveNodeAssignedVarCallees(graph, kb)
		respellGoPointerReceivers(graph, b.ecosystem)
		b.expandRetypedGoInterfaceCalls(graph, before)
	})
}

// goCalleeSnapshot records the callee key of every Go call, by caller and
// call index, before the passes that retype Go receivers run.
func (b *Builder) goCalleeSnapshot(graph *CallGraph) map[string][]string {
	if b.ecosystem != ecosystemGo {
		return nil
	}
	snapshot := make(map[string][]string, len(graph.Functions))
	for callerKey, fn := range graph.Functions {
		keys := make([]string, len(fn.Calls))
		for i := range fn.Calls {
			keys[i] = fn.Calls[i].Callee.String()
		}
		snapshot[callerKey] = keys
	}
	return snapshot
}

// expandRetypedGoInterfaceCalls links the implementations of an interface
// method to a Go call the receiver-typing passes moved onto it. Interface
// dispatch is expanded while the caller index is built, before those passes
// run, so a call whose receiver only a producer's declared result types
// (`u, _ := d.indirect(v); u.UnmarshalJSON(data)`, as encoding/json and its
// forks write it) stopped at the interface's method, which has no body: what
// the implementations call read unreachable although it runs (oracle: go-jose
// GO-2020-0010, whose json fork calls JsonWebKey.UnmarshalJSON so).
func (b *Builder) expandRetypedGoInterfaceCalls(graph *CallGraph, before map[string][]string) {
	if b.ecosystem != ecosystemGo || len(before) == 0 {
		return
	}
	var idx *dispatchIndexes
	expanded := 0
	for callerKey, fn := range graph.Functions {
		old := before[callerKey]
		for i := range fn.Calls {
			call := &fn.Calls[i]
			calleeKey := call.Callee.String()
			if i < len(old) && old[i] == calleeKey {
				continue
			}
			decl, ok := graph.Functions[calleeKey]
			if !ok || call.StaticReceiver || !b.dispatchesToOverrides(decl) {
				continue
			}
			if idx == nil {
				built := newSeededDispatchIndexes(graph, b.ecosystem)
				idx = &built
			}
			res := idx.expandInterfaceDispatchMemoized(b, calleeKey, graph)
			if len(res.direct) > 0 || len(res.nameOnly) > 0 || res.sharedNameOnlyHub.Name != "" {
				idx.emitInterfaceDispatchResult(graph, callerKey, calleeKey, call, res)
				expanded++
			}
		}
	}
	if idx != nil {
		idx.attachSyntheticHubs(graph)
	}
	if expanded > 0 {
		log.Info().Int("expanded", expanded).Msg("Expanded interface dispatch of retyped Go calls")
	}
}

// indexCallers runs the passes that settle call targets from the parsed
// source, then builds the reverse caller index (with interface dispatch and
// the fluent fallback) over them.
func (b *Builder) indexCallers(graph *CallGraph) {
	pruneGoPredeclaredCalls(graph, b.ecosystem)
	resolveGoDotImportCalls(graph, b.ecosystem)
	resolveGoFieldReceiverCalls(graph, b.ecosystem)
	resolveNodeReExportedCalls(graph)
	resolveNodeTypedReceivers(graph)
	b.linkNodePackageCalls(graph)
	resolveConstructedReceivers(graph)
	b.buildCallerIndex(graph)
	linkRedefinitionVariants(graph)
	rekeyGoGuardVariants(graph)
}

// analyzePackage parses all source files in a package directory,
// recursing into subdirectories to handle sub-packages. When the parser
// supports cloning and more than one CPU is available, directories are parsed
// concurrently; results are merged in the exact serial traversal order so the
// collision handling in addAnalyses behaves identically either way.
func (b *Builder) analyzePackage(pkg PackageDir, graph *CallGraph) error {
	b.restorePackageState(b.enterPackage(pkg))
	defer b.leavePackage()
	cloner, ok := b.parser.(ParserCloner)
	workers := runtime.GOMAXPROCS(0)
	if !ok || workers <= 1 {
		return b.analyzeDir(pkg.Dir, pkg.ImportPath, graph, pkg.Version == "")
	}
	return b.analyzePackagesParallel([]PackageDir{pkg}, graph, cloner, workers)[0]
}

// analyzePackages parses every package into graph, in order. With a cloneable
// parser and more than one CPU, the directories of all packages share one
// worker pool, so a package with few directories no longer waits for the
// previous one, and are merged in the serial order.
func (b *Builder) analyzePackages(packages []PackageDir, graph *CallGraph) {
	cloner, ok := b.parser.(ParserCloner)
	workers := runtime.GOMAXPROCS(0)
	var errs []error
	if ok && workers > 1 {
		errs = b.analyzePackagesParallel(packages, graph, cloner, workers)
	} else {
		errs = make([]error, len(packages))
		for i := range packages {
			errs[i] = b.analyzePackage(packages[i], graph)
		}
	}
	for i, err := range errs {
		if err != nil {
			log.Debug().Err(err).Str("package", packages[i].ImportPath).Msg("Failed to analyze package")
		}
	}
}

// packageState is the per-package builder state a package's walk and merge
// read: set by enterPackage, cleared by leavePackage.
type packageState struct {
	root               string
	importPath         string
	artifact           string
	excludeDirs        map[string]struct{}
	pythonProjectRoots map[string]struct{}
	include            *includeScope
}

// enterPackage computes pkg's state. It sets the builder's exclusions while
// it discovers the Python project roots, whose walk honors them, and leaves
// the builder without package state.
func (b *Builder) enterPackage(pkg PackageDir) packageState {
	state := packageState{
		root:       filepath.Clean(pkg.Dir),
		importPath: pkg.ImportPath,
		artifact:   artifactNameFor(b.ecosystem, pkg),
	}
	if len(pkg.ExcludeDirs) > 0 {
		state.excludeDirs = make(map[string]struct{}, len(pkg.ExcludeDirs))
		for _, dir := range pkg.ExcludeDirs {
			state.excludeDirs[filepath.Clean(dir)] = struct{}{}
		}
	}
	if b.ecosystem == ecosystemPython && pkg.Version == "" {
		b.restorePackageState(packageState{root: state.root, importPath: state.importPath, artifact: state.artifact, excludeDirs: state.excludeDirs})
		state.pythonProjectRoots = discoverPythonProjectRoots(state.root, b.pythonDependencyNames, b.skipWalkDirectory)
		b.leavePackage()
	}
	state.include = newIncludeScope(pkg.Dir, pkg.IncludeFiles)
	return state
}

func (b *Builder) restorePackageState(state packageState) {
	b.packageRoot = state.root
	b.packageImportPath = state.importPath
	b.currentArtifact = state.artifact
	b.excludeDirs = state.excludeDirs
	b.pythonProjectRoots = state.pythonProjectRoots
	b.include = state.include
}

// leavePackage clears the state that must not outlive a package's analysis.
// The root, import path and artifact stay, as they always have.
func (b *Builder) leavePackage() {
	b.excludeDirs = nil
	b.include = nil
}

// parseDirWork is one directory to parse: the unit of parallelism.
type parseDirWork struct {
	dir        string
	importPath string
}

// publicTypePathProvider is a parser that knows the public paths its
// ecosystem's re-exports give a declared type.
type publicTypePathProvider interface {
	PublicTypePaths() map[string][]string
}

// publicPathProvider is a parser that knows what its ecosystem's re-exports
// make public, for every kind of name.
type publicPathProvider interface {
	PublicPaths() (paths map[string]string, globs map[string][]string)
}

// NestedModuleNamer lets a parser re-root the import path when traversal
// enters a directory that declares its own module. Mining workspaces unpack a
// module one or more directories below the scan root (<workspace>/<host>/
// <path>@<version>/go.mod), so without this the subtree is named after the
// workspace directory and every cross-package call inside the module resolves
// to the declared import path instead — leaving the two halves unmatchable in
// the exported graph.
type NestedModuleNamer interface {
	NestedModulePath(dir string) string
}

// LayoutDirNamer lets a parser declare a directory directly under the package
// root transparent: it exists for packaging, names no module, and its children
// keep the root's import path. Python's src/ and lib/ layouts put the importable
// package one directory down, so without this pycryptodome's `lib/Crypto` is
// keyed `lib.Crypto`, a path no `import` statement ever spells. Only the
// package root's own children qualify: a nested directory of the same name is
// the parser's to interpret.
type LayoutDirNamer interface {
	IsLayoutDir(dir string) bool
}

func (b *Builder) subImportPath(subDir, parentPath, dirName string) string {
	if namer, ok := b.parser.(NestedModuleNamer); ok {
		if modulePath := namer.NestedModulePath(subDir); modulePath != "" {
			return modulePath
		}
	}
	if _, ok := b.pythonProjectRoots[subDir]; ok {
		return b.packageImportPath
	}
	if namer, ok := b.parser.(LayoutDirNamer); ok && b.isLayoutParent(filepath.Dir(subDir)) && namer.IsLayoutDir(subDir) {
		return parentPath
	}
	return b.parser.SubPackagePath(parentPath, dirName)
}

// isLayoutParent reports whether dir is where a packaging layout directory may
// sit: the package root, or a nested Python project's root.
func (b *Builder) isLayoutParent(dir string) bool {
	if dir == b.packageRoot {
		return true
	}
	_, ok := b.pythonProjectRoots[dir]
	return ok
}

// collectParseDirs reproduces analyzeDir's pre-order traversal (directory
// first, then its subdirectories in os.ReadDir order) without parsing, so
// analyzePackageParallel can merge parse results in exactly the order the
// serial path would have produced them.
// dirSkippingParser lets a parser exclude directories by shape, not just by
// literal name: the go tool ignores every directory whose name begins with
// "_" (x/crypto's _asm avo generators, for one), a rule no other ecosystem
// shares — Python's _internal packages are real, importable code.
type dirSkippingParser interface {
	SkipsDirNamed(name string) bool
}

func (b *Builder) parserSkipsDir(name string) bool {
	p, ok := b.parser.(dirSkippingParser)
	return ok && p.SkipsDirNamed(name)
}

func (b *Builder) skipWalkDirectory(path, name string) bool {
	if strings.HasPrefix(name, ".") || b.parserSkipsDir(name) {
		return true
	}
	if _, excluded := b.excludeDirs[filepath.Clean(path)]; excluded {
		return true
	}
	if b.include != nil && !b.include.walk[filepath.Clean(path)] {
		return true
	}
	if b.skipMatcher == nil {
		return false
	}
	return skip.ShouldSkipUnder(b.skipMatcher, b.packageRoot, path, true)
}

func (b *Builder) collectParseDirs(dir, importPath string) []parseDirWork {
	work := []parseDirWork{{dir: dir, importPath: importPath}}
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		log.Debug().Err(readErr).Str("dir", dir).Msg("Failed to read directory during call graph traversal")
		return work
	}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		subDir := filepath.Join(dir, name)
		if b.skipWalkDirectory(subDir, name) {
			continue
		}
		subImportPath := b.subImportPath(subDir, importPath, name)
		work = append(work, b.collectParseDirs(subDir, subImportPath)...)
	}
	return work
}

// parsePackageWork is one package of a parallel parse: its state, its
// directories in serial traversal order and, per directory, the parse result.
type parsePackageWork struct {
	state packageState
	dirs  []parseDirWork
	// units are the package's parse units in serial order: a whole
	// directory, or one file of a directory a directoryFileSplitter split.
	units   []parseUnit
	results [][]*FileAnalysis
	errs    []error
	pending atomic.Int64
	done    chan struct{}
}

// parseUnit is one directory, or one file of a directory, of one package: the
// unit of parallelism.
type parseUnit struct {
	pkg, dir int
	// file is set for one file of a split directory, parsed against shared.
	file   string
	shared any
}

// parseTask is one unit of one package in the pool's queue.
type parseTask struct {
	pkg, unit int
}

// analyzePackagesParallel fans the directory parsing of all packages out over
// one pool of workers and merges each package, in order, as soon as all its
// directories are parsed. A worker clones a fresh parser for each package it
// moves to, as a per-package pool did. Mirrors the serial path's error
// contract: a failure on a package's root directory aborts that package with
// that error (nothing merged), while subdirectory failures are logged and
// skipped. It returns one error per package.
func (b *Builder) analyzePackagesParallel(packages []PackageDir, graph *CallGraph, cloner ParserCloner, workers int) []error {
	work, tasks := b.planPackageParses(packages)
	merged, wait := b.startParsePool(work, tasks, cloner, workers)
	defer wait()

	errs := make([]error, len(packages))
	for i, w := range work {
		<-w.done
		errs[i] = b.mergePackageParse(graph, packages[i], w)
		w.results = nil
		merged()
	}
	return errs
}

// planPackageParses walks each package with its state in place and lists its
// parse units, then every unit of every package as one task queue in order.
func (b *Builder) planPackageParses(packages []PackageDir) ([]*parsePackageWork, []parseTask) {
	work := make([]*parsePackageWork, len(packages))
	var tasks []parseTask
	for i := range packages {
		state := b.enterPackage(packages[i])
		b.restorePackageState(state)
		dirs := slices.DeleteFunc(b.collectParseDirs(packages[i].Dir, packages[i].ImportPath), func(w parseDirWork) bool { return !b.parsesDir(w.dir) })
		b.leavePackage()
		w := &parsePackageWork{state: state, dirs: dirs, done: make(chan struct{})}
		for j := range dirs {
			w.units = append(w.units, b.splitParseDir(i, j, dirs[j].dir, state.include)...)
		}
		w.results = make([][]*FileAnalysis, len(w.units))
		w.errs = make([]error, len(w.units))
		w.pending.Store(int64(len(w.units)))
		if len(w.units) == 0 {
			close(w.done)
		}
		work[i] = w
		for j := range w.units {
			tasks = append(tasks, parseTask{pkg: i, unit: j})
		}
	}
	return work, tasks
}

// parsePackageWindow bounds, per worker, how many packages may be handed to
// the parse pool ahead of the one being merged, so one slow early package
// holds back the parse of the rest instead of letting all their analyses
// pile up unmerged.
const parsePackageWindow = 4

// startParsePool parses tasks on up to workers goroutines, closing a package's
// done channel when its last unit is parsed. The caller merges the packages in
// order and calls merged after each; the pool hands out the tasks of at most
// parsePackageWindow packages per worker ahead of the merge. The returned wait
// stops handing out tasks and blocks until every worker has exited.
func (b *Builder) startParsePool(work []*parsePackageWork, tasks []parseTask, cloner ParserCloner, workers int) (merged, wait func()) {
	window := make(chan struct{}, workers*parsePackageWindow)
	stop := make(chan struct{})
	jobs := dispatchParseTasks(len(work), tasks, window, stop)
	var wg sync.WaitGroup
	for range min(workers, len(tasks)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var parser Parser
			lastPackage := -1
			for task := range jobs {
				if task.pkg != lastPackage {
					parser, lastPackage = cloner.CloneParser(), task.pkg
				}
				b.parseTask(parser, work[task.pkg], task.unit)
			}
		}()
	}
	merged = func() { <-window }
	wait = func() {
		close(stop)
		wg.Wait()
	}
	return merged, wait
}

// dispatchParseTasks hands out tasks in order, those of a package only once
// it takes a token in window, until stop is closed.
func dispatchParseTasks(packages int, tasks []parseTask, window, stop chan struct{}) <-chan parseTask {
	jobs := make(chan parseTask)
	go func() {
		defer close(jobs)
		next := 0
		for pkg := range packages {
			select {
			case window <- struct{}{}:
			case <-stop:
				return
			}
			for ; next < len(tasks) && tasks[next].pkg == pkg; next++ {
				select {
				case jobs <- tasks[next]:
				case <-stop:
					return
				}
			}
		}
	}()
	return jobs
}

// parseTask parses unit of w with parser and records its result.
func (b *Builder) parseTask(parser Parser, w *parsePackageWork, unitIndex int) {
	unit := w.units[unitIndex]
	dir := w.dirs[unit.dir]
	started := time.Now()
	if splitter, ok := parser.(directoryFileSplitter); ok && unit.file != "" {
		w.results[unitIndex] = splitter.ParseSplitFiles(dir.dir, dir.importPath, []string{unit.file}, unit.shared)
	} else {
		w.results[unitIndex], w.errs[unitIndex] = b.parseDirectory(parser, w.state.include, dir.dir, dir.importPath)
	}
	if took := time.Since(started); took >= slowParseNote {
		perf.Note("slow_parse package=%s dir=%s file=%s wall_ms=%d", w.state.importPath, dir.dir, filepath.Base(unit.file), took.Milliseconds())
	}
	if w.pending.Add(-1) == 0 {
		close(w.done)
	}
}

// mergePackageParse adds a parsed package's analyses to graph in serial
// order, or returns its root directory's parse error.
func (b *Builder) mergePackageParse(graph *CallGraph, pkg PackageDir, w *parsePackageWork) error {
	if len(w.units) > 0 && w.errs[0] != nil && w.dirs[w.units[0].dir].dir == pkg.Dir {
		return w.errs[0]
	}
	b.restorePackageState(w.state)
	defer b.leavePackage()
	for j := range w.units {
		if w.errs[j] != nil {
			log.Debug().Err(w.errs[j]).Str("dir", w.dirs[w.units[j].dir].dir).Msg("Failed to analyze subdirectory")
			continue
		}
		b.addAnalyses(graph, w.results[j], pkg.Version == "")
	}
	return nil
}

// splitParseDir returns the parse units of directory dir (index dirIndex) of
// package pkg: one per file when the parser splits directories, else the whole
// directory. A directory the split cannot list stays whole, so its parse
// reports the error as before.
func (b *Builder) splitParseDir(pkg, dirIndex int, dir string, include *includeScope) []parseUnit {
	whole := []parseUnit{{pkg: pkg, dir: dirIndex}}
	splitter, ok := b.parser.(directoryFileSplitter)
	if !ok {
		return whole
	}
	var keep func(path string) bool
	if include != nil {
		files := include.files
		keep = func(path string) bool { return files[path] }
	}
	files, shared, err := splitter.SplitDirectory(dir, keep)
	if err != nil {
		return whole
	}
	units := make([]parseUnit, 0, len(files))
	for _, file := range files {
		units = append(units, parseUnit{pkg: pkg, dir: dirIndex, file: file, shared: shared})
	}
	return units
}

func (b *Builder) analyzeDir(dir, importPath string, graph *CallGraph, projectLocal bool) error {
	if b.parsesDir(dir) {
		analyses, err := b.parseDirectory(b.parser, b.include, dir, importPath)
		if err != nil {
			return err
		}
		b.addAnalyses(graph, analyses, projectLocal)
	}
	b.analyzeSubdirs(dir, importPath, graph, projectLocal)
	return nil
}

// parseDirectory parses dir with parser, reading only the current package's
// listed files when the parser can skip the others.
func (b *Builder) parseDirectory(parser Parser, include *includeScope, dir, importPath string) ([]*FileAnalysis, error) {
	selective, ok := parser.(SelectiveParser)
	if include == nil || !ok {
		return parser.ParseDirectory(dir, importPath)
	}
	files := include.files
	return selective.ParseDirectorySelected(dir, importPath, func(path string) bool { return files[path] })
}

func (b *Builder) addAnalyses(graph *CallGraph, analyses []*FileAnalysis, projectLocal bool) {
	for _, analysis := range analyses {
		if b.skipSourceFile(analysis) {
			continue
		}
		if analysis.rubyBindings != nil {
			if graph.rubyBindings == nil {
				graph.rubyBindings = make(rubyBindings)
			}
			for name, kind := range analysis.rubyBindings {
				graph.rubyBindings.record(name, kind)
			}
		}
		b.applyEcosystemAnalysisHooks(graph, analysis, projectLocal)
		mergeSourceSupertypes(graph, analysis.Supertypes)
		if analysis.pythonFields != nil {
			graph.pythonFields = append(graph.pythonFields, analysis.pythonFields)
		}
		mergeGoStructFields(graph, analysis.GoStructFields, analysis.PackagePath)
		b.mergeAnalysisFunctions(graph, analysis)
		mergeNamedValues(graph, analysis)
		mergeJavaMemberTypes(graph, analysis)
		graph.entryRefs = append(graph.entryRefs, analysis.EntryRefs...)
		if graph.valueOrigins == nil && len(analysis.valueOrigins) > 0 {
			graph.valueOrigins = make(map[valueRef]valueOrigin)
		}
		maps.Copy(graph.valueOrigins, analysis.valueOrigins)
		mergeNodeFileFacts(graph, analysis)
	}
}

func (b *Builder) skipSourceFile(analysis *FileAnalysis) bool {
	if analysis == nil || analysis.FilePath == "" {
		return false
	}
	if b.include != nil && !b.include.files[filepath.Clean(analysis.FilePath)] {
		return true
	}
	if b.skipMatcher == nil {
		return false
	}
	return skip.ShouldSkipUnder(b.skipMatcher, b.packageRoot, analysis.FilePath, false)
}

// applyEcosystemAnalysisHooks runs the per-analysis, ecosystem-specific
// bookkeeping that must happen before an analysis's declarations are merged
// into the graph: C++ project-local linkage tracking and Python re-export
// accumulation.
func (b *Builder) applyEcosystemAnalysisHooks(graph *CallGraph, analysis *FileAnalysis, projectLocal bool) {
	if b.ecosystem == ecosystemNode {
		if b.nodeSourceFiles == nil {
			b.nodeSourceFiles = make(map[string]bool)
		}
		b.nodeSourceFiles[filepath.Clean(analysis.FilePath)] = true
	}
	if b.ecosystem == ecosystemNode && nodeLoadsRelativeModule(analysis.NodeImports) {
		if b.nodeRelativeLoaders == nil {
			b.nodeRelativeLoaders = make(map[string]bool)
		}
		b.nodeRelativeLoaders[filepath.Clean(analysis.FilePath)] = true
	}
	for name := range analysis.cNonFunctions {
		if b.cNonFunctions != nil {
			b.cNonFunctions[name] = true
		}
	}
	if b.ecosystem == ecosystemCPP {
		if projectLocal {
			addCPPProjectDeclarations(graph, analysis)
		} else {
			clearCPPDependencyLocalLinkage(analysis)
		}
		if b.cppBuild != nil {
			b.cppBuild.add(analysis, projectLocal)
		}
	}
	// Re-export accumulation is restricted to project-local analyses only.
	// The design's stated goal is stitching sibling files WITHIN the same
	// project package; a non-project-local (versioned dependency) package's
	// __init__.py re-exports must never be recorded, because contract KB
	// YAMLs key their methods on a dependency's PUBLIC re-export FQN (e.g.
	// "authlib.jose.(JsonWebSignature).<init>"). Recording and later
	// rewriting that FQN to the dependency's internal sub-package path would
	// silently break KB matching for every consumer of that dependency when
	// the dependency's own source is present in the graph (dependency scan /
	// mining). See TestBuilder_InitPyReexport_DoesNotRewriteKBKeyedDependency.
	if b.ecosystem == ecosystemPython && projectLocal && len(analysis.PythonReExports) > 0 {
		b.recordPythonReExports(analysis.PackagePath, analysis.PythonReExports)
	}
	if b.ecosystem == ecosystemRust {
		recordRustScopeFacts(graph, analysis)
	}
	if b.ecosystem == ecosystemPython {
		b.recordPythonModule(analysis, projectLocal)
		if projectLocal {
			b.pythonProjectAnalyses = append(b.pythonProjectAnalyses, analysis)
		}
		if projectLocal && len(analysis.PythonImports) > 0 {
			if graph.PythonImports == nil {
				graph.PythonImports = make(map[string][]PythonImport)
			}
			graph.PythonImports[analysis.FilePath] = analysis.PythonImports
		}
	}
	if b.ecosystem == ecosystemGo && projectLocal && len(analysis.GoValues) > 0 {
		if graph.GoValues == nil {
			graph.GoValues = make(map[string][]GoValue)
		}
		graph.GoValues[analysis.FilePath] = analysis.GoValues
	}
	if b.ecosystem == ecosystemGo && projectLocal && len(analysis.GoBlocks) > 0 {
		if graph.GoBlocks == nil {
			graph.GoBlocks = make(map[string][]GoBlock)
		}
		graph.GoBlocks[analysis.FilePath] = analysis.GoBlocks
	}
	if b.ecosystem == ecosystemGo && projectLocal && len(analysis.GoGuards) > 0 {
		if graph.GoGuards == nil {
			graph.GoGuards = make(map[string][]GoGuard)
		}
		graph.GoGuards[analysis.FilePath] = analysis.GoGuards
	}
	if b.ecosystem == ecosystemCSharp && projectLocal && len(analysis.CSharpUsings) > 0 {
		if graph.CSharpUsings == nil {
			graph.CSharpUsings = make(map[string][]CSharpUsing)
		}
		graph.CSharpUsings[analysis.FilePath] = analysis.CSharpUsings
	}
	if b.ecosystem == ecosystemGo && projectLocal && len(analysis.GoImports) > 0 {
		if graph.GoImports == nil {
			graph.GoImports = make(map[string][]GoImport)
		}
		graph.GoImports[analysis.FilePath] = analysis.GoImports
	}
	if (b.ecosystem == ecosystemC || b.ecosystem == ecosystemCPP) && projectLocal && len(analysis.CIncludes) > 0 {
		if graph.CIncludes == nil {
			graph.CIncludes = make(map[string][]CInclude)
		}
		graph.CIncludes[analysis.FilePath] = analysis.CIncludes
	}
	if (b.ecosystem == ecosystemC || b.ecosystem == ecosystemCPP) && projectLocal && len(analysis.CStrings) > 0 {
		if graph.CStrings == nil {
			graph.CStrings = make(map[string][]CString)
		}
		graph.CStrings[analysis.FilePath] = analysis.CStrings
	}
	if b.ecosystem == ecosystemNode && projectLocal && len(analysis.NodeImports) > 0 {
		if graph.NodeImports == nil {
			graph.NodeImports = make(map[string][]NodeImport)
		}
		graph.NodeImports[analysis.FilePath] = analysis.NodeImports
	}
	if b.ecosystem == ecosystemNode && projectLocal && len(analysis.NodeObjectLiterals) > 0 {
		if graph.NodeObjectLiterals == nil {
			graph.NodeObjectLiterals = make(map[string][]NodeObjectLiteral)
		}
		graph.NodeObjectLiterals[analysis.FilePath] = analysis.NodeObjectLiterals
	}
	if b.ecosystem == ecosystemNode && projectLocal {
		for i := range analysis.nodePropertyReads {
			graph.nodePropertyReads = append(graph.nodePropertyReads, &analysis.nodePropertyReads[i])
		}
	}
}

func (b *Builder) recordPythonModule(analysis *FileAnalysis, projectLocal bool) {
	if b.pythonModules == nil {
		b.pythonModules = make(map[string]bool)
	}
	b.pythonModules[analysis.PackagePath] = true
	root := ""
	if projectLocal {
		root = b.packageImportPath
	}
	if root != "" {
		if b.pythonRootedAnalyses == nil {
			b.pythonRootedAnalyses = make(map[string][]*FileAnalysis)
		}
		b.pythonRootedAnalyses[root] = append(b.pythonRootedAnalyses[root], analysis)
	}
	initPy := pythonModuleDottedPathStem(analysis.FilePath) == ""
	for local := range analysis.FromImports {
		imp := pythonInitImport{
			pkg:      analysis.PackagePath,
			local:    local,
			module:   analysis.Imports[local],
			original: pythonImportedName(analysis, local),
			root:     root,
		}
		b.pythonModuleImports = append(b.pythonModuleImports, imp)
		if initPy {
			b.pythonInitImports = append(b.pythonInitImports, imp)
		}
	}
}

// resolvePythonPublicPaths maps each name an `__init__.py` imports, spelled
// as its package's attribute, to the module that declares it. A chain of
// re-exports (`pkg` from `pkg.sub`, `pkg.sub` from `pkg.sub.mod`) resolves to
// its end, and a name imported from its own path maps to nothing.
func resolvePythonPublicPaths(imports []pythonInitImport, modules map[string]bool) map[string]string {
	next := make(map[string]string, len(imports))
	for _, imp := range imports {
		if imp.pkg == "" || imp.module == "" {
			continue
		}
		module := imp.module
		if imp.root != "" {
			module = qualifyPythonProjectModule(module, imp.root, modules)
		}
		next[imp.pkg+"."+imp.local] = module + "." + imp.original
	}
	public := make(map[string]string, len(next))
	for path, target := range next {
		seen := map[string]bool{path: true}
		for {
			further, ok := next[target]
			if !ok || seen[target] {
				break
			}
			seen[target] = true
			target = further
		}
		if target != path {
			public[path] = target
		}
	}
	return public
}

// pythonPublicPathDeclaration returns the declaration a call names through a
// package's re-export or another module's import (pythonImportedPath), when
// the callee, keyed calleeKey, names no declaration itself: a call to
// `jwt.encode` reaches `jwt.api_jwt.encode`. The callee
// keeps its own spelling, which is the one contracts key on.
func pythonPublicPathDeclaration(graph *CallGraph, callee FunctionID, calleeKey string) (string, bool) {
	if len(graph.PythonPublicPaths) == 0 && len(graph.pythonImportedNames) == 0 || callee.Package == "" {
		return "", false
	}
	if _, ok := graph.Functions[calleeKey]; ok {
		return "", false
	}
	symbol := callee.Name
	if callee.Type != "" {
		symbol = callee.Type
	}
	target, ok := pythonImportedPath(graph, callee.Package+"."+symbol)
	if !ok {
		return "", false
	}
	sep := strings.LastIndex(target, ".")
	if sep <= 0 {
		return "", false
	}
	declared := FunctionID{Package: target[:sep], Name: target[sep+1:]}
	if callee.Type != "" {
		declared.Type, declared.Name = target[sep+1:], callee.Name
	}
	key := declared.String()
	if _, ok := graph.Functions[key]; !ok {
		return "", false
	}
	return key, true
}

// finishPythonBuild resolves, once every package is parsed, what a Python
// build could only record per file: project-qualified imports, the public
// paths `__init__.py` files give names, and re-exported symbols.
func (b *Builder) finishPythonBuild(graph *CallGraph) {
	qualifyPythonProjectImports(b.pythonModules, b.pythonRootedAnalyses)
	qualifyPythonProjectSupertypes(graph, b.pythonModules, b.pythonRootModules())
	graph.PythonPublicPaths = resolvePythonPublicPaths(b.pythonInitImports, b.pythonModules)
	graph.pythonImportedNames = resolvePythonPublicPaths(b.pythonModuleImports, b.pythonModules)
	applyPythonReExports(graph, b.pythonReExports)
	b.pythonClasses = newPythonClassIndex(graph)
	resolvePythonOwnClassCalls(graph, b.pythonClasses)
	settlePythonPropertyReads(graph, b.pythonClasses)
	graph.PythonExports = resolvePythonExports(graph, b.pythonClasses, b.pythonModules, pythonExportModules(b.pythonProjectAnalyses))
	settlePythonImportCalls(graph, b.pythonProjectAnalyses)
}

// pythonRootModules lists the root modules the build's project-local Python
// modules are keyed under, in a fixed order.
func (b *Builder) pythonRootModules() []string {
	roots := make([]string, 0, len(b.pythonRootedAnalyses))
	for root := range b.pythonRootedAnalyses {
		roots = append(roots, root)
	}
	sort.Strings(roots)
	return roots
}

// resetPythonBuildState clears what one Python build accumulates across its
// packages, so a Builder reused for another build starts empty.
func (b *Builder) resetPythonBuildState() {
	b.pythonClasses = nil
	b.pythonReExports = nil
	b.pythonModules = nil
	b.pythonRootedAnalyses = nil
	b.pythonInitImports = nil
	b.pythonModuleImports = nil
	b.pythonProjectAnalyses = nil
}

// qualifyPythonProjectImports prefixes a project's root module onto each
// absolute import of one of the project's own modules. A manifest-named
// project keys its modules under that name (`probe.app.digest` for
// `app/digest.py` in project `probe`), but no import statement spells the
// name: `from app.digest import digest` names `app.digest`, and the call
// linked to nothing. rooted maps each root module to the project-local
// analyses parsed under it.
//
// The callee is requalified only when its module is not one the build parsed
// under its own spelling and the qualified module is, so a call into a
// dependency or the standard library keeps the spelling the contracts key on.
// Relative imports already resolve against the qualified package and need no
// rewrite.
func qualifyPythonProjectImports(modules map[string]bool, rooted map[string][]*FileAnalysis) {
	for root, analyses := range rooted {
		for _, analysis := range analyses {
			for i := range analysis.Functions {
				calls := analysis.Functions[i].Calls
				for j := range calls {
					qualifyPythonProjectCallee(&calls[j].Callee, root, modules)
				}
				for j, implicit := range analysis.Functions[i].ImplicitCalls {
					if implicit.pythonImport || implicit.pythonClassValue {
						qualifyPythonProjectCallee(&analysis.Functions[i].ImplicitCalls[j].Callee, root, modules)
					}
				}
				if ret := &analysis.Functions[i].pythonReturn; ret.pkg != "" {
					ret.pkg = qualifyPythonProjectDottedName(ret.pkg, root, modules)
				}
			}
			qualifyPythonImports(analysis.PythonImports, root, modules)
			if facts := analysis.pythonFields; facts != nil {
				for i := range facts.writes {
					w := &facts.writes[i]
					if w.evidence == pythonFieldDeclared || w.evidence == pythonFieldObject {
						w.declared.pkg = qualifyPythonProjectDottedName(w.declared.pkg, root, modules)
					}
					if w.target.pkg != "" {
						w.target.pkg = qualifyPythonProjectDottedName(w.target.pkg, root, modules)
					}
					if w.object.pkg != "" {
						w.object.pkg = qualifyPythonProjectDottedName(w.object.pkg, root, modules)
					}
				}
			}
		}
	}
}

// qualifyPythonProjectSupertypes is qualifyPythonProjectImports for the bases
// of a project's classes: `class Leaf(Base)` after `from app.base import Base`
// names app.base.Base, which project probe keys probe.app.base.Base.
func qualifyPythonProjectSupertypes(graph *CallGraph, modules map[string]bool, roots []string) {
	for owner, bases := range graph.SourceSupertypes {
		for _, root := range roots {
			if !strings.HasPrefix(owner, root+".") {
				continue
			}
			for i, base := range bases {
				bases[i] = qualifyPythonProjectDottedName(base, root, modules)
			}
			break
		}
	}
}

// qualifyPythonProjectDottedName requalifies the module part of a dotted name
// (`app.base.Base`, `app.base.Outer.Inner`): the longest prefix the build
// parsed is kept, else the longest one the build parsed under root.
func qualifyPythonProjectDottedName(name, root string, modules map[string]bool) string {
	for cut := len(name); cut > 0; cut = strings.LastIndex(name[:cut], ".") {
		if modules[name[:cut]] {
			return name
		}
	}
	for cut := len(name); cut > 0; cut = strings.LastIndex(name[:cut], ".") {
		if modules[root+"."+name[:cut]] {
			return root + "." + name
		}
	}
	return name
}

// qualifyPythonProjectCallee requalifies a callee's package, a module or a
// class reached through one (`from app.signer import Signer` then
// `Signer.default()` is keyed under app.signer.Signer).
func qualifyPythonProjectCallee(callee *FunctionID, root string, modules map[string]bool) {
	callee.Package = qualifyPythonProjectDottedName(callee.Package, root, modules)
}

func qualifyPythonProjectModule(module, root string, modules map[string]bool) string {
	if module == "" || modules[module] {
		return module
	}
	if qualified := root + "." + module; modules[qualified] {
		return qualified
	}
	return module
}

// mergeAnalysisFunctions merges one analysis's declarations into the graph,
// applying the stub-preference rule on a key collision.
func (b *Builder) mergeAnalysisFunctions(graph *CallGraph, analysis *FileAnalysis) {
	for i := range analysis.Functions {
		fn := &analysis.Functions[i]
		b.artifacts.record(fn, b.currentArtifact)
		key := fn.ID.String()
		if existing, ok := graph.Functions[key]; ok {
			if b.ecosystem == ecosystemRuby {
				if graph.rubyRedefined == nil {
					graph.rubyRedefined = make(map[string]bool)
				}
				graph.rubyRedefined[key] = true
			}
			if keepExistingDecl(existing, fn) {
				continue
			}
			if b.mergeRustTypedMethodCollision(graph, key, existing, fn) {
				continue
			}
			if b.mergeCSharpOverloadCollision(graph, key, existing, fn) {
				continue
			}
			if b.mergePythonRedefinition(graph, key, existing, fn) {
				continue
			}
			if b.rekeyRedefinition(graph, existing, fn) {
				continue
			}
		}
		graph.Functions[key] = fn
	}
}

// rekeyRedefinition keeps a C, C++ or Go declaration whose key another
// declaration already holds under a key of its own, scoped to its file as a
// static function's is (`<pkg>/<file>.<name>`), and further by its line when a
// declaration of the same file holds that key too (`<pkg>/<file>@<line>.<name>`).
//
// A package defines one name more than once when the variants are chosen by
// the build: a C library's alternative backends in one directory (libjwt's
// jwt-openssl.c and jwt-gnutls.c both define jwt_sign_sha_hmac), #if/#else
// bodies of one file, Go files behind opposite build constraints
// (command_unix.go and command_windows.go, `//go:build purego` and its
// negation). Last-write-wins dropped every call of the earlier bodies, and
// unioning the calls into one declaration reported each call in the file of
// whichever body held the key: a call names no file of its own, it is read in
// its caller's file, so a body has to stay a declaration of its own file.
// Calls to the name still resolve to the declaration that holds the package
// key, the first one read, which links to this one (linkRedefinitionVariants).
func (b *Builder) rekeyRedefinition(graph *CallGraph, existing, candidate *FunctionDecl) bool {
	if b.ecosystem != ecosystemC && b.ecosystem != ecosystemCPP && b.ecosystem != ecosystemGo {
		return false
	}
	if existing == candidate || candidate.FilePath == "" {
		return false
	}
	id := candidate.ID
	base := filepath.Base(candidate.FilePath)
	switch {
	case id.Package == "":
		id.Package = base
	case id.Package != base && !strings.HasSuffix(id.Package, "/"+base):
		id.Package += "/" + base
	}
	if _, taken := graph.Functions[id.String()]; taken {
		id.Package += "@" + strconv.Itoa(candidate.StartLine)
	}
	if _, taken := graph.Functions[id.String()]; taken {
		return false
	}
	candidate.variantOf = existing.ID.String()
	candidate.ID = id
	graph.Functions[id.String()] = candidate
	return true
}

// linkRedefinitionVariants draws an exact edge from each declaration a
// redefinition was kept beside to the redefinition. Calls and references name
// the declaration holding the plain key, the first body read, and which body
// the build compiles is a condition the scan cannot decide (an #if, a Go
// build constraint): a
// dispatch table naming an `#ifndef HAVE_X` stub reached the stub and never
// the real implementation in the `#else` branch. The edge goes from the first
// body rather than from each of its callers so that a caller in another
// component, which the stitch joins to the plain key, reaches every body too.
func linkRedefinitionVariants(graph *CallGraph) {
	for key, fn := range graph.Functions {
		if fn.variantOf == "" || fn.variantOf == key {
			continue
		}
		if _, declared := graph.Functions[fn.variantOf]; !declared || slices.Contains(graph.Callers[key], fn.variantOf) {
			continue
		}
		graph.Callers[key] = append(graph.Callers[key], fn.variantOf)
		recordEdgeResolution(graph, fn.variantOf, key, EdgeKindExact, "", 0, 0, 0)
	}
}

// mergeRustTypedMethodCollision unions the calls of two declarations that share
// one `Type.method` key, instead of letting the later one replace the earlier.
//
// Rust allows a type to have an inherent `fn feed` and a trait impl's `fn feed`,
// and the contract KB keys BOTH as `Type.method` on purpose:
// `impl Digest for Sha256 { fn update }` is the RustCrypto shape and
// `sha2::Sha256.update` has to match it. So neither side may be given a
// different key, and last-write-wins silently discarded a whole function body.
// Idiomatic Rust puts the substantive `impl T { .. }` before the trait impls, so
// the survivor was usually the one-line forwarder:
//
//	age 0.11.1 src/plugin.rs:625 age.(IdentityPluginV1).unwrap_stanzas — the whole
//	plugin decryption path, 58 edges — replaced by a 2-edge forwarder at :732.
//	quinn-proto 0.11.9 src/crypto/rustls.rs:220/232
//	quinn-proto::crypto.(HeaderKey).decrypt/.encrypt, 7 edges each.
//	quinn-proto::connection.(Retransmits).bitor_assign, 9.
//	quinn.(RecvStream).poll_read, 5. p256 Scalar add/sub/invert/square/double/
//	is_odd, 11. 32 declarations and 119 edges across the corpus.
//
// Unioning over-approximates reachability BETWEEN two same-named methods of one
// type, which is a far smaller error than deleting a 58-edge decryption path.
//
// The earlier declaration's own position and signature are kept, so the caller
// key points at the substantive body rather than at the forwarder.
//
// A free function defined twice in one file is the same shape: the variants
// sit under mutually exclusive `#[cfg]` attributes (`#[cfg(unix)] fn main` and
// `#[cfg(not(unix))] fn main`), the parser reads both, and last-write-wins
// dropped every call of the earlier body (rcgen examples/rsa-irc-openssl.rs,
// azure_core src/hmac.rs's three hmac_sha256, redis src/tls.rs). Which body
// is compiled depends on the build, so the graph keeps both, as Go keeps its
// build-tagged variants. Free functions of one key in two files are left
// alone: a call names no file, and a merged body would read the other file's
// calls in the wrong one.
func (b *Builder) mergeRustTypedMethodCollision(graph *CallGraph, key string, existing, candidate *FunctionDecl) bool {
	if b.ecosystem != ecosystemRust || existing == candidate {
		return false
	}
	if existing.ID.Type == "" && existing.FilePath != candidate.FilePath {
		return false
	}
	merged := *existing
	merged.Calls = appendUnseenCalls(existing.Calls, candidate.Calls)
	if len(merged.ReturnSources) == 0 {
		merged.ReturnSources = candidate.ReturnSources
	}
	// References and declarations carry no file of their own: they are read
	// in the declaration's file, so only a body of the same file adds its own.
	if candidate.FilePath == existing.FilePath {
		merged.ConstantRefs = appendUnseenAt(existing.ConstantRefs, candidate.ConstantRefs,
			func(r *ConstantRef) [2]int { return [2]int{r.Line, r.StartCol} })
		merged.Declarations = appendUnseenAt(existing.Declarations, candidate.Declarations,
			func(d *VarDecl) [2]int { return [2]int{d.Line, d.StartCol} })
	}
	graph.Functions[key] = &merged
	return true
}

// mergeCSharpOverloadCollision settles two C# declarations that share one
// key. Overloads differ by their parameter types, not their arity, so
// `ComputeSHA256(byte[])` and `ComputeSHA256(string)` are one key and
// last-write-wins dropped one body and every crypto call in it -- ShareX
// declares four `SHA256.Create()` sites and two were lost that way. Overloads
// of one file union their calls into the declaration that holds the key; the
// finding's own line is the call site's, so the report is unchanged, and
// mergeRustTypedMethodCollision is the precedent.
//
// A declaration of ANOTHER file is not an overload: C# spreads a partial
// class over files, and language-ext writes a `Prelude` in dozens of them.
// Unioning those would report a call under the file of whichever declaration
// held the key, so each keeps a key of its own, scoped to its file as C's
// redefinitions are.
func (b *Builder) mergeCSharpOverloadCollision(graph *CallGraph, key string, existing, candidate *FunctionDecl) bool {
	if b.ecosystem != ecosystemCSharp || existing == candidate {
		return false
	}
	if candidate.FilePath != existing.FilePath {
		return b.rekeyCSharpPartial(graph, candidate)
	}
	merged := *existing
	merged.csharpOptional = 0 // The merged body cannot identify a unique optional overload.
	merged.Calls = appendUnseenCalls(existing.Calls, candidate.Calls)
	if len(merged.ReturnSources) == 0 {
		merged.ReturnSources = candidate.ReturnSources
	}
	merged.Declarations = appendUnseenAt(existing.Declarations, candidate.Declarations,
		func(d *VarDecl) [2]int { return [2]int{d.Line, d.StartCol} })
	merged.AttributeStores = appendUnseenAt(existing.AttributeStores, candidate.AttributeStores,
		func(a *AttributeStore) [2]int { return [2]int{a.Line, a.StartCol} })
	graph.Functions[key] = &merged
	return true
}

// rekeyCSharpPartial keeps a declaration whose key another file's already
// holds under a key of its own, scoped to its file and, if that is taken too,
// to its line. Calls to the name still resolve to the declaration that holds
// the plain key, the first one read.
func (b *Builder) rekeyCSharpPartial(graph *CallGraph, candidate *FunctionDecl) bool {
	if candidate.FilePath == "" {
		return false
	}
	id := candidate.ID
	base := filepath.Base(candidate.FilePath)
	if id.Package == "" {
		id.Package = base
	} else {
		id.Package += "/" + base
	}
	if _, taken := graph.Functions[id.String()]; taken {
		id.Package += "@" + strconv.Itoa(candidate.StartLine)
	}
	if _, taken := graph.Functions[id.String()]; taken {
		return false
	}
	candidate.ID = id
	graph.Functions[id.String()] = candidate
	return true
}

// mergePythonRedefinition unions the calls of two Python declarations of one
// key in one file. A module defines a name again in the other branch of an
// if / try block (`try: def f(): <fast> except ImportError: def f(): <slow>`),
// and a property's setter reuses its getter's name; which body runs depends
// on the environment or the access, so the graph keeps both. The later
// declaration stays the declaration, as before the merge: after `@overload`
// signatures it is the one with the body.
func (b *Builder) mergePythonRedefinition(graph *CallGraph, key string, existing, candidate *FunctionDecl) bool {
	if b.ecosystem != ecosystemPython {
		return false
	}
	if existing == candidate || existing.FilePath != candidate.FilePath {
		return false
	}
	merged := *candidate
	merged.Calls = appendUnseenCalls(candidate.Calls, existing.Calls)
	if len(merged.ReturnSources) == 0 {
		merged.ReturnSources = existing.ReturnSources
	}
	merged.ConstantRefs = appendUnseenAt(candidate.ConstantRefs, existing.ConstantRefs,
		func(r *ConstantRef) [2]int { return [2]int{r.Line, r.StartCol} })
	merged.AttributeStores = appendUnseenAt(candidate.AttributeStores, existing.AttributeStores,
		func(s *AttributeStore) [2]int { return [2]int{s.Line, s.StartCol} })
	merged.Declarations = appendUnseenAt(candidate.Declarations, existing.Declarations,
		func(d *VarDecl) [2]int { return [2]int{d.Line, d.StartCol} })
	merged.Casts = appendUnseenAt(candidate.Casts, existing.Casts,
		func(c *CastExpr) [2]int { return [2]int{c.Line, c.StartCol} })
	merged.LocalBindings = appendUnseenBindings(candidate.LocalBindings, existing.LocalBindings)
	graph.Functions[key] = &merged
	return true
}

// appendUnseenAt appends the items of from whose position (at) no item of
// into has. Merging runs once per colliding declaration, so it has to be
// idempotent.
func appendUnseenAt[T any](into, from []T, at func(*T) [2]int) []T {
	if len(from) == 0 {
		return into
	}
	seen := make(map[[2]int]bool, len(into))
	for i := range into {
		seen[at(&into[i])] = true
	}
	out := append([]T(nil), into...)
	for i := range from {
		if !seen[at(&from[i])] {
			out = append(out, from[i])
		}
	}
	return out
}

// appendUnseenBindings appends the local bindings of from that into does not
// hold (same name and statement position), keeping source order.
func appendUnseenBindings(into, from []LocalBinding) []LocalBinding {
	if len(from) == 0 {
		return into
	}
	type at struct {
		name      string
		line, col int
	}
	seen := make(map[at]bool, len(into))
	for _, b := range into {
		seen[at{b.Name, b.Line, b.Col}] = true
	}
	out := append([]LocalBinding(nil), into...)
	for _, b := range from {
		if !seen[at{b.Name, b.Line, b.Col}] {
			out = append(out, b)
		}
	}
	slices.SortStableFunc(out, func(a, b LocalBinding) int {
		return cmp.Or(cmp.Compare(a.Line, b.Line), cmp.Compare(a.Col, b.Col), cmp.Compare(a.Name, b.Name))
	})
	return out
}

// appendUnseenCalls appends the calls of one body to another's, skipping any
// call already present at the same position with the same callee. Merging runs
// once per colliding declaration, so it has to be idempotent.
func appendUnseenCalls(into, from []FunctionCall) []FunctionCall {
	if len(from) == 0 {
		return into
	}
	type site struct {
		callee   string
		filePath string
		line     int
		startCol int
	}
	seen := make(map[site]bool, len(into))
	for i := range into {
		seen[site{into[i].Callee.String(), into[i].FilePath, into[i].Line, into[i].StartCol}] = true
	}
	merged := into
	for i := range from {
		at := site{from[i].Callee.String(), from[i].FilePath, from[i].Line, from[i].StartCol}
		if seen[at] {
			continue
		}
		seen[at] = true
		merged = append(merged, from[i])
	}
	return merged
}

func clearCPPDependencyLocalLinkage(analysis *FileAnalysis) {
	for i := range analysis.Functions {
		fn := &analysis.Functions[i]
		for j := range fn.Calls {
			if fn.Calls[j].Callee.Type != "" {
				fn.Calls[j].Callee.Linkage = ""
			}
		}
		for j := range fn.ReturnSources {
			target := fn.ReturnSources[j].CallTarget
			if target != nil && target.Type != "" {
				target.Linkage = ""
			}
		}
	}
}

func addCPPProjectDeclarations(graph *CallGraph, analysis *FileAnalysis) {
	for typeName := range analysis.DeclaredTypes {
		graph.ProjectDeclaredTypes[typeName] = true
	}
	for i := range analysis.Functions {
		if method := cppContractMethod(&analysis.Functions[i].ID); method != "" {
			graph.ProjectDeclaredFunctions[method] = true
		}
	}
}

func markCPPProjectLocalCalls(graph *CallGraph) {
	for _, fn := range graph.Functions {
		for i := range fn.Calls {
			markCPPProjectLocalTarget(&fn.Calls[i].Callee, graph.ProjectDeclaredTypes, graph.ProjectDeclaredFunctions)
		}
		for i := range fn.ReturnSources {
			if fn.ReturnSources[i].CallTarget != nil {
				markCPPProjectLocalTarget(fn.ReturnSources[i].CallTarget, graph.ProjectDeclaredTypes, graph.ProjectDeclaredFunctions)
			}
		}
	}
}

func markCPPProjectLocalTarget(target *FunctionID, declaredTypes, declaredFunctions map[string]bool) {
	if declaredTypes[target.Type] || declaredTypes[target.Type+"::"+BaseFunctionName(target.Name)] || declaredFunctions[cppContractMethod(target)] {
		target.Linkage = LinkageInternal
	}
}

func (b *Builder) analyzeSubdirs(dir, importPath string, graph *CallGraph, projectLocal bool) {
	// Recurse into subdirectories
	entries, readErr := os.ReadDir(dir)
	if readErr != nil {
		log.Debug().Err(readErr).Str("dir", dir).Msg("Failed to read directory during call graph traversal")
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		name := entry.Name()
		subDir := filepath.Join(dir, name)
		if b.skipWalkDirectory(subDir, name) {
			continue
		}
		subImportPath := b.subImportPath(subDir, importPath, name)
		if err := b.analyzeDir(subDir, subImportPath, graph, projectLocal); err != nil {
			log.Debug().Err(err).Str("dir", subDir).Msg("Failed to analyze subdirectory")
		}
	}
}

func keepExistingDecl(existing, candidate *FunctionDecl) bool {
	return isPythonStubPath(candidate.FilePath) && !isPythonStubPath(existing.FilePath)
}

func isPythonStubPath(path string) bool {
	return strings.HasSuffix(path, ".pyi")
}

// recordPythonReExports merges one file's __init__.py re-exports into the
// builder's per-package accumulator, keyed by the owning package's dotted
// path (first binding per symbol wins, matching the parser's own
// first-import-wins convention — relevant if a package somehow had more
// than one __init__.py analyzed, which does not happen today but keeps the
// merge deterministic).
func (b *Builder) recordPythonReExports(packagePath string, reexports map[string]string) {
	if b.pythonReExports == nil {
		b.pythonReExports = make(map[string]map[string]string)
	}
	table := b.pythonReExports[packagePath]
	if table == nil {
		table = make(map[string]string)
		b.pythonReExports[packagePath] = table
	}
	for symbol, origin := range reexports {
		if _, exists := table[symbol]; exists {
			continue
		}
		table[symbol] = origin
	}
}

// applyPythonReExports rewrites a re-exported Python symbol's callee
// package once, after Phase 1 source parsing, so a sibling file's
// `from pkg import Name` resolves through `pkg/__init__.py`'s
// `from .mod import Name` to the symbol's real declaring module. table maps
// a package's dotted path to its recorded re-exports (symbol -> origin
// module dotted path). The rewrite is gated on in-graph evidence only: it
// fires ONLY when the rewritten FQN exists as a declaration in the graph
// AND the original FQN does not — never unconditionally, since contract KB
// YAMLs key on public re-export paths (e.g. "Crypto.Cipher.AES.new") that an
// unconditional rewrite would destroy. See design.md "re-export stitching is
// a builder post-parse rewrite, gated on in-graph evidence".
func applyPythonReExports(graph *CallGraph, table map[string]map[string]string) {
	if len(table) == 0 {
		return
	}
	for _, fn := range graph.Functions {
		for i := range fn.Calls {
			rewritePythonReExportedCallee(graph, &fn.Calls[i].Callee, table)
		}
	}
}

// rewritePythonReExportedCallee rewrites callee.Package in place when it
// names a re-exported symbol whose rewritten FQN is a graph declaration and
// whose original FQN is not. The re-exported symbol is callee.Type for a
// constructor/method callee (Type != "") or callee.Name for a plain
// function callee (Type == "").
func rewritePythonReExportedCallee(graph *CallGraph, callee *FunctionID, table map[string]map[string]string) {
	reexports, ok := table[callee.Package]
	if !ok {
		return
	}
	symbol := callee.Name
	if callee.Type != "" {
		symbol = callee.Type
	}
	origin, ok := reexports[symbol]
	if !ok || origin == callee.Package {
		return
	}

	original := callee.String()
	rewritten := FunctionID{Package: origin, Type: callee.Type, Name: callee.Name}
	if _, exists := graph.Functions[rewritten.String()]; !exists {
		return
	}
	if _, exists := graph.Functions[original]; exists {
		return
	}
	callee.Package = origin
}

// buildCallerIndex builds the reverse index: for each callee, which functions call it.
func (b *Builder) buildCallerIndex(graph *CallGraph) {
	idx := newDispatchIndexes(graph, b.ecosystem)
	if b.ecosystem == ecosystemGo {
		idx.goMethodsByType = indexGoMethodsByType(graph)
	}

	for callerKey, fn := range graph.Functions {
		for i := range fn.Calls {
			b.indexCallDispatch(graph, callerKey, &fn.Calls[i], idx)
		}
		b.indexCSharpMethodGroups(graph, callerKey, fn, idx)
		joinRustPublicPathCalls(graph, callerKey, fn, idx)
		for i := range fn.ImplicitCalls {
			if call := &fn.ImplicitCalls[i]; call.pythonImport || call.pythonClassValue {
				calleeKey := call.Callee.String()
				kind := EdgeKindExact
				if call.pythonClassValue {
					kind = EdgeKindNameOnly
				}
				idx.addCallerIndexed(graph.Callers, calleeKey, callerKey)
				recordCallEdgeResolution(graph, callerKey, calleeKey, kind, "", call)
				continue
			}
			if fn.ImplicitCalls[i].Reference {
				b.indexCallbackReference(graph, callerKey, &fn.ImplicitCalls[i], idx)
				continue
			}
			b.indexCallDispatch(graph, callerKey, &fn.ImplicitCalls[i], idx)
		}
	}
	idx.attachSyntheticHubs(graph)
}

func newDispatchIndexes(graph *CallGraph, ecosystem string) dispatchIndexes {
	hierarchy := newDispatchHierarchy(graph)
	byParamCount := indexMethodsByParamCount(graph)
	classByRootArity := indexClassMethodsByRootArity(graph)
	return dispatchIndexes{
		methodsByName:              indexMethodsByName(graph),
		methodsByParamCount:        byParamCount,
		methodsByOwnerArity:        indexMethodsByOwnerAndArity(graph),
		classByRootArity:           classByRootArity,
		incompleteByRootParamCount: indexIncompleteMethodsByRootParamCount(byParamCount, hierarchy),
		incompleteClassByRootArity: indexIncompleteClassMethodsByRootArity(classByRootArity, hierarchy),
		methodsByQualifiedArity:    indexMethodsByQualifiedArity(graph),
		subclassByTypeName:         indexSubclassByTypeName(graph),
		knownClassTypes:            indexKnownClassTypes(graph),
		hierarchy:                  hierarchy,
		overloads:                  newOverloadSelector(graph, hierarchy),
		nonStaticSites:             countNonStaticCallSites(graph, ecosystem),
		singleArtifact:             graph.artifacts.singleArtifact(),
		interfaceDispatchMemo:      make(map[string]interfaceDispatchResult),
		abstractDispatchMemo:       make(map[string]abstractDispatchResult),
		syntheticHubs:              make(map[string]*FunctionDecl),
		emittedHubs:                make(map[string]bool),
		callerSeen:                 make(map[string]map[string]struct{}),
	}
}

// reindexPythonRetypedCalls indexes the calls whose receiver type was learned
// after the caller index was built: the type-resolution passes rewrite
// `s.scan()` to `Scanner.scan` in place, but the reverse index still holds the
// pre-rewrite key. This covers a receiver typed from a constructor, from a
// declared return annotation and from a contract's return type alike.
//
// A call the parser keyed by its receiver's text (FunctionCall.pythonUntyped)
// and a pass retyped is indexed again from scratch: the edges its call site
// drew under the old key (the untyped key itself and its name-only fallback)
// go, and indexCallDispatch draws the ones the typed callee gets, whether it
// is declared in the graph or lives in a dependency. Without that the export
// kept the stale `<module>.(priv).sign` as the site's external call, and
// found no call under that key to take the site's text, receiver and
// arguments from, while the typed target had no edge at all. A retyped call
// whose target is declared but that has no parse-time key of its own (an
// annotated receiver) is only added, as before. The dedup set is seeded from
// the existing index, so an edge already present is not duplicated.
//
// Callers is filled in map order, so the lists this pass touched are sorted.
func (b *Builder) reindexPythonRetypedCalls(graph *CallGraph) {
	type pending struct {
		callerKey string
		call      *FunctionCall
	}
	var reindex []pending
	var sites *pythonSiteIndex
	for callerKey, fn := range graph.Functions {
		if !isPythonSourceFile(fn.FilePath) {
			continue
		}
		for i := range fn.Calls {
			call := &fn.Calls[i]
			if call.pythonUntyped != "" && call.Callee.String() != call.pythonUntyped {
				if sites == nil {
					sites = indexPythonEdgeResolutionsBySite(graph)
				}
				sites.drop(graph, callerKey, call)
			} else if call.ResolvedReceiverType == "" {
				continue
			} else if _, declared := graph.Functions[call.Callee.String()]; !declared {
				continue
			}
			reindex = append(reindex, pending{callerKey: callerKey, call: call})
		}
	}
	if len(reindex) == 0 {
		return
	}
	// Every stale site is gone before any call is indexed again, so dropping
	// one site never removes an edge another call's new indexing drew.
	idx := newSeededDispatchIndexes(graph, b.ecosystem)
	for _, p := range reindex {
		b.indexCallDispatch(graph, p.callerKey, p.call, idx)
	}
	idx.attachSyntheticHubs(graph)
	for _, callers := range graph.Callers {
		sort.Strings(callers)
	}
}

// pythonCallSite is one call's position in its caller.
type pythonCallSite struct {
	caller                 string
	line, startCol, endCol int
}

// pythonSiteIndex holds the recorded edge resolutions by the call site they
// were drawn from, and how many each caller-callee pair has.
type pythonSiteIndex struct {
	bySite map[pythonCallSite][]string
	pairs  map[string]int
}

func indexPythonEdgeResolutionsBySite(graph *CallGraph) *pythonSiteIndex {
	idx := &pythonSiteIndex{bySite: make(map[pythonCallSite][]string), pairs: make(map[string]int)}
	for key, res := range graph.EdgeResolutions {
		caller, callee, ok := EdgeResolutionEndpoints(key, res)
		if !ok {
			continue
		}
		site := pythonCallSite{caller: caller, line: res.CallSite, startCol: res.StartCol, endCol: res.EndCol}
		idx.bySite[site] = append(idx.bySite[site], key)
		idx.pairs[EdgeResolutionKeyPrefix(caller, callee)]++
	}
	return idx
}

// drop removes the edges a call's site drew under its old key: each
// resolution recorded at the site, and the caller from each of those callees'
// caller lists unless a resolution recorded at another of its sites still
// draws it (every indexed call records one at its own site).
func (idx *pythonSiteIndex) drop(graph *CallGraph, callerKey string, call *FunctionCall) {
	site := pythonCallSite{caller: callerKey, line: call.Line, startCol: call.StartCol, endCol: call.EndCol}
	keys := idx.bySite[site]
	delete(idx.bySite, site)
	callees := make(map[string]bool, len(keys))
	for _, key := range keys {
		if _, callee, ok := EdgeResolutionEndpoints(key, graph.EdgeResolutions[key]); ok {
			callees[callee] = true
			idx.pairs[EdgeResolutionKeyPrefix(callerKey, callee)]--
		}
		delete(graph.EdgeResolutions, key)
	}
	for callee := range callees {
		if idx.pairs[EdgeResolutionKeyPrefix(callerKey, callee)] == 0 {
			removeCaller(graph.Callers, callee, callerKey)
		}
	}
}

// newSeededDispatchIndexes is newDispatchIndexes with the dedup set already
// holding every edge graph.Callers has, for a pass that runs after the index
// was built.
func newSeededDispatchIndexes(graph *CallGraph, ecosystem string) dispatchIndexes {
	idx := newDispatchIndexes(graph, ecosystem)
	for callee, callers := range graph.Callers {
		set := make(map[string]struct{}, len(callers))
		for _, c := range callers {
			set[c] = struct{}{}
		}
		idx.callerSeen[callee] = set
	}
	return idx
}

// dispatchIndexes bundles the lookup tables buildCallerIndex needs to expand
// one call site into all of its dispatch aliases (overloads, interface/abstract
// virtual dispatch, Python subclass dispatch, fluent fallback).
//
// interfaceDispatchMemo/abstractDispatchMemo cache expansion results per callee
// target: both expansions depend only on the target and the (immutable during
// buildCallerIndex) graph/index state, while popular targets are re-expanded
// once per call site — on dispatch-heavy corpora such as bcprov the same
// interface method is expanded thousands of times. A nil slice is a valid
// cached value, so presence is tracked with the two-value map lookup.
//
// callerSeen mirrors graph.Callers as callee → set-of-callers so the hot path
// can dedup in O(1) instead of addCaller's linear scan over fan-in slices.
// Only buildCallerIndex uses it; later passes call addCaller at low volume.
type dispatchIndexes struct {
	methodsByName              map[string][]*FunctionDecl
	methodsByParamCount        map[string][]indexedMethod
	methodsByOwnerArity        map[string]map[string][]indexedMethod
	classByRootArity           map[nameArityRootKey][]indexedMethod
	incompleteByRootParamCount map[nameArityRootKey][]indexedMethod
	incompleteClassByRootArity map[nameArityRootKey][]indexedMethod
	methodsByQualifiedArity    map[string][]string
	subclassByTypeName         map[string][]*FunctionDecl
	knownClassTypes            map[string]bool
	hierarchy                  *dispatchHierarchy
	overloads                  *overloadSelector
	nonStaticSites             map[string]int
	singleArtifact             bool
	interfaceDispatchMemo      map[string]interfaceDispatchResult
	abstractDispatchMemo       map[string]abstractDispatchResult
	syntheticHubs              map[string]*FunctionDecl
	emittedHubs                map[string]bool
	callerSeen                 map[string]map[string]struct{}
	// goMethodsByType holds a Go graph's methods by receiver type
	// (indexGoMethodsByType); nil for other ecosystems.
	goMethodsByType map[string][]string
}

// addCallerIndexed is addCaller's O(1) equivalent for the buildCallerIndex hot
// path, backed by the dispatchIndexes.callerSeen set. Semantics are identical:
// append callerKey to callers[calleeKey] unless already present.
func (idx dispatchIndexes) addCallerIndexed(callers map[string][]string, calleeKey, callerKey string) {
	set := idx.callerSeen[calleeKey]
	if set == nil {
		set = make(map[string]struct{}, 4)
		idx.callerSeen[calleeKey] = set
	}
	if _, dup := set[callerKey]; dup {
		return
	}
	set[callerKey] = struct{}{}
	callers[calleeKey] = append(callers[calleeKey], callerKey)
}

func (idx dispatchIndexes) expandInterfaceDispatchMemoized(b *Builder, calleeKey string, graph *CallGraph) interfaceDispatchResult {
	if res, ok := idx.interfaceDispatchMemo[calleeKey]; ok {
		return res
	}
	res := b.expandInterfaceDispatch(calleeKey, graph, idx)
	idx.interfaceDispatchMemo[calleeKey] = res
	return res
}

func (idx dispatchIndexes) expandAbstractClassDispatchMemoized(b *Builder, callee FunctionID, calleeKey string, graph *CallGraph) abstractDispatchResult {
	if res, ok := idx.abstractDispatchMemo[calleeKey]; ok {
		return res
	}
	res := b.expandAbstractClassDispatch(callee, graph, idx)
	idx.abstractDispatchMemo[calleeKey] = res
	return res
}

// indexCallDispatch records the direct edge for one call site plus every
// synthesized dispatch alias (overloads, interface/abstract virtual dispatch,
// Python subclass dispatch, fluent fallback), each with its own edge
// classification.
func (b *Builder) indexCallDispatch(graph *CallGraph, callerKey string, call *FunctionCall, idx dispatchIndexes) {
	calleeKey := call.Callee.String()
	if call.nodeUnboundMember && call.Callee.Type == "" && (call.Callee.Package == "" || graph.Functions[calleeKey] != nil) {
		// `getThing().digest()` or `param.digest()`: no receiver binds the call
		// to the module function of the same name. It stays a call of the
		// method of a value nothing typed, keyed by the bare name, which no
		// function declares, so it is not lost with that function's key.
		call.Callee = FunctionID{Name: call.Callee.Name}
		calleeKey = call.Callee.String()
		idx.addCallerIndexed(graph.Callers, calleeKey, callerKey)
		recordCallEdgeResolution(graph, callerKey, calleeKey, EdgeKindExact, "", call)
		return
	}
	idx.addCallerIndexed(graph.Callers, calleeKey, callerKey)
	recordCallEdgeResolution(graph, callerKey, calleeKey, b.callEdgeKind(call), "", call)
	if b.ecosystem == ecosystemPython {
		if declared, ok := pythonPublicPathDeclaration(graph, call.Callee, calleeKey); ok {
			idx.addCallerIndexed(graph.Callers, declared, callerKey)
			recordCallEdgeResolution(graph, callerKey, declared, EdgeKindExact, "", call)
		}
		if declared, ok := b.pythonClasses.constructorDeclaration(graph, call.Callee, calleeKey); ok {
			idx.addCallerIndexed(graph.Callers, declared, callerKey)
			recordCallEdgeResolution(graph, callerKey, declared, EdgeKindExact, "", call)
		}
		if declared, ok := b.pythonClasses.classMemberDeclaration(graph, call.Callee, calleeKey); ok {
			idx.addCallerIndexed(graph.Callers, declared, callerKey)
			recordCallEdgeResolution(graph, callerKey, declared, EdgeKindExact, "", call)
		}
		if declared, ok := b.pythonClasses.typedMethodDeclaration(graph, call.Callee, calleeKey); ok {
			idx.addCallerIndexed(graph.Callers, declared, callerKey)
			recordCallEdgeResolution(graph, callerKey, declared, EdgeKindExact, "", call)
		}
	}

	overloadTargets := b.expandOverloadCandidates(call.Callee, idx.methodsByQualifiedArity)
	if call.javaMethodReference {
		overloadTargets = referencedOverloads(call.Callee, idx.methodsByName)
	}
	if _, declared := graph.Functions[calleeKey]; !declared && !call.javaMethodReference {
		overloadTargets = idx.overloads.selectOverloads(graph, call, graph.Functions[callerKey], overloadTargets)
	}
	resolvedTargets := make([]string, 1, 1+len(overloadTargets))
	resolvedTargets[0] = calleeKey
	for _, target := range overloadTargets {
		idx.addCallerIndexed(graph.Callers, target, callerKey)
		recordCallEdgeResolution(graph, callerKey, target, EdgeKindExact, "", call)
		resolvedTargets = append(resolvedTargets, target)
	}

	static := call.StaticReceiver || (b.ecosystem == ecosystemPython && pythonBindsStatically(call))
	for _, target := range resolvedTargets {
		if static {
			// A type-qualified call binds statically: no implementation of
			// an interface or override in a subtype can be its target.
			break
		}
		res := idx.expandInterfaceDispatchMemoized(b, target, graph)
		if len(res.direct) > 0 || len(res.nameOnly) > 0 || res.sharedNameOnlyHub.Name != "" {
			idx.emitInterfaceDispatchResult(graph, callerKey, target, call, res)
		}
		for _, alias := range b.expandPythonSubclassDispatch(target, graph, idx.subclassByTypeName) {
			idx.addCallerIndexed(graph.Callers, alias.CalleeKey, callerKey)
			recordCallEdgeResolution(graph, callerKey, alias.CalleeKey, EdgeKindPythonSubclassDispatch, alias.DeclaredType, call)
		}
	}

	abstractRes := idx.expandAbstractClassDispatchMemoized(b, call.Callee, calleeKey, graph)
	if len(abstractRes.inherited) > 0 || len(abstractRes.overrides) > 0 || len(abstractRes.heuristic) > 0 || abstractRes.sharedNameOnlyHub.Name != "" {
		idx.emitAbstractDispatchResult(graph, callerKey, call.Callee, calleeKey, call, abstractRes)
	}

	if call.cpp != nil {
		for _, edge := range call.cpp.edges {
			idx.addCallerIndexed(graph.Callers, edge.key, callerKey)
			recordCallEdgeResolution(graph, callerKey, edge.key, edge.kind, edge.declaredType, call)
		}
	}

	b.indexFluentFallback(graph, callerKey, call, idx)
}

// cppContractKB is the contract KB resolveCPPCalls consults before the
// build loads it for inference: the configured one, else the installed C++
// KB, or nil when none loads.
func (b *Builder) cppContractKB() *contracts.KnowledgeBase {
	if b.kb != nil {
		return b.kb
	}
	kb, err := contracts.ForEcosystem(b.ecosystem)
	if err != nil {
		return nil
	}
	return kb
}

func (b *Builder) indexFluentFallback(graph *CallGraph, callerKey string, call *FunctionCall, idx dispatchIndexes) {
	for _, alias := range b.expandFluentFallback(call, graph, idx.methodsByName) {
		idx.addCallerIndexed(graph.Callers, alias, callerKey)
		recordCallEdgeResolution(graph, callerKey, alias, EdgeKindNameOnly, "", call)
	}
}

func recordCallEdgeResolution(graph *CallGraph, callerKey, calleeKey string, kind EdgeKind, declaredType string, call *FunctionCall) {
	recordEdgeResolution(graph, callerKey, calleeKey, kind, declaredType, call.Line, call.StartCol, call.EndCol)
	if call.ResolvedReceiverType == "" {
		return
	}

	method, arity := "", 0
	if calleeID, err := ParseFunctionID(calleeKey); err == nil {
		method = BaseFunctionName(calleeID.Name)
		arity = functionArity(calleeID.Name)
	}
	key := EdgeResolutionKey(callerKey, calleeKey, EdgeResolution{
		DeclaredType: declaredType,
		MethodName:   method,
		Arity:        arity,
		CallSite:     call.Line,
		StartCol:     call.StartCol,
		EndCol:       call.EndCol,
	})
	if resolution, ok := graph.EdgeResolutions[key]; ok {
		resolution.ResolvedReceiverType = call.ResolvedReceiverType
		graph.EdgeResolutions[key] = resolution
	}
}

// recordEdgeResolution stores how a caller->callee edge was resolved, keeping
// the highest-trust classification when the same edge is reached via multiple
// paths (a direct exact call must never be downgraded to a dispatch guess).
// MethodName and Arity are derived from the callee key so dispatch siblings of
// one call site share a stable grouping identity downstream.
func recordEdgeResolution(graph *CallGraph, callerKey, calleeKey string, kind EdgeKind, declaredType string, callSite, startCol, endCol int) {
	if graph.EdgeResolutions == nil {
		graph.EdgeResolutions = make(map[string]EdgeResolution)
	}
	method, arity := "", 0
	if calleeID, err := ParseFunctionID(calleeKey); err == nil {
		method = BaseFunctionName(calleeID.Name)
		arity = functionArity(calleeID.Name)
	}
	resolution := EdgeResolution{
		Kind:         kind,
		DeclaredType: declaredType,
		MethodName:   method,
		Arity:        arity,
		CallSite:     callSite,
		StartCol:     startCol,
		EndCol:       endCol,
		callerKey:    callerKey,
		calleeKey:    calleeKey,
	}
	key := EdgeResolutionKey(callerKey, calleeKey, resolution)
	if existing, ok := graph.EdgeResolutions[key]; ok && edgeKindRank(existing.Kind) >= edgeKindRank(kind) {
		return
	}
	graph.EdgeResolutions[key] = resolution
}

// dropCallEdgeResolution forgets the exact resolution a call recorded under
// oldKey, the callee it had before a pass retyped it, so the edge keeps no
// site for a call that no longer targets it.
func dropCallEdgeResolution(graph *CallGraph, callerKey, oldKey string, call *FunctionCall) {
	method, arity := "", 0
	if calleeID, err := ParseFunctionID(oldKey); err == nil {
		method = BaseFunctionName(calleeID.Name)
		arity = functionArity(calleeID.Name)
	}
	delete(graph.EdgeResolutions, EdgeResolutionKey(callerKey, oldKey, EdgeResolution{
		MethodName: method, Arity: arity, CallSite: call.Line, StartCol: call.StartCol, EndCol: call.EndCol,
	}))
}

func indexMethodsByName(graph *CallGraph) map[string][]*FunctionDecl {
	index := make(map[string][]*FunctionDecl)
	for _, fn := range graph.Functions {
		baseName := methodLookupName(fn.ID.Name)
		index[baseName] = append(index[baseName], fn)
	}
	return index
}

func indexMethodsByQualifiedArity(graph *CallGraph) map[string][]string {
	index := make(map[string][]string)
	keys := make([]string, 0, len(graph.Functions))
	for key := range graph.Functions {
		keys = append(keys, key)
	}
	sort.Strings(keys)

	for _, key := range keys {
		fn := graph.Functions[key]
		index[qualifiedMethodArityKey(fn.ID.Package, fn.ID.Type, fn.ID.Name)] = append(
			index[qualifiedMethodArityKey(fn.ID.Package, fn.ID.Type, fn.ID.Name)],
			key,
		)
	}
	return index
}

// indexKnownClassTypes builds the set of "Package|Type" pairs for every
// class-owned declaration in the graph. Used by expandAbstractClassDispatch to
// tell apart "this Type is a real parsed class, just missing a body for this
// particular method+arity" (an abstract method left undefined on an
// intermediate class) from "this Type is unknown to the graph entirely"
// (an unresolved/external callee, where no dispatch inference is safe).
func indexKnownClassTypes(graph *CallGraph) map[string]bool {
	index := make(map[string]bool)
	for _, fn := range graph.Functions {
		if fn.OwnerType != ownerTypeClass || fn.ID.Type == "" {
			continue
		}
		index[fn.ID.Package+"|"+fn.ID.Type] = true
	}
	return index
}

// indexSubclassByTypeName builds a map from base-class simple name → list of
// FunctionDecl pointers belonging to subclass methods that declare that base.
// Used exclusively by expandPythonSubclassDispatch. Only class-typed decls with
// non-empty OwnerBases are indexed.
func indexSubclassByTypeName(graph *CallGraph) map[string][]*FunctionDecl {
	index := make(map[string][]*FunctionDecl)
	for _, fn := range graph.Functions {
		if fn.OwnerType != ownerTypeClass || len(fn.OwnerBases) == 0 {
			continue
		}
		for _, base := range fn.OwnerBases {
			base = strings.TrimSpace(base)
			if base == "" {
				continue
			}
			index[base] = append(index[base], fn)
		}
	}
	return index
}

// pythonSubclassDispatchAlias is one synthesized Python subclass dispatch edge
// target plus the base class type that was expanded.
type pythonSubclassDispatchAlias struct {
	CalleeKey    string
	DeclaredType string
}

// expandPythonSubclassDispatch links a base-class method call to concrete
// subclass overrides. It fires ONLY when:
//   - The resolved callee belongs to a "class"-typed decl (not module, not interface).
//   - The ecosystem is "python" (Python-only; Java uses expandInterfaceDispatch).
//   - At least one other class in the graph declares the callee's OwnerName (or Type)
//     as a base via OwnerBases and defines the same method name+arity.
//
// Java interface dispatch is unchanged — it still uses OwnerType == "interface".
func (b *Builder) expandPythonSubclassDispatch(
	calleeKey string,
	graph *CallGraph,
	subclassByTypeName map[string][]*FunctionDecl,
) []pythonSubclassDispatchAlias {
	if b.ecosystem != ecosystemPython {
		return nil
	}

	calleeDecl, ok := graph.Functions[calleeKey]
	if !ok || calleeDecl.OwnerType != ownerTypeClass || calleeDecl.ID.Type == "" {
		return nil
	}

	// Look for subclass methods whose OwnerBases list includes this callee's Type.
	candidates := subclassByTypeName[calleeDecl.ID.Type]
	if len(candidates) == 0 {
		return nil
	}

	baseName := methodLookupName(calleeDecl.ID.Name)
	baseArity := len(calleeDecl.Parameters)
	declaredType := interfaceDeclaredType(calleeDecl.ID)

	var keys []string
	for _, candidate := range candidates {
		// Must be a class method (not module) and match name+arity.
		if candidate.OwnerType != ownerTypeClass {
			continue
		}
		if methodLookupName(candidate.ID.Name) != baseName {
			continue
		}
		if len(candidate.Parameters) != baseArity {
			continue
		}
		// Do not self-alias.
		if candidate.ID.String() == calleeKey {
			continue
		}
		keys = append(keys, candidate.ID.String())
	}

	sort.Strings(keys)
	results := make([]pythonSubclassDispatchAlias, 0, len(keys))
	for _, k := range keys {
		results = append(results, pythonSubclassDispatchAlias{CalleeKey: k, DeclaredType: declaredType})
	}
	return results
}

func addCaller(callers map[string][]string, calleeKey, callerKey string, oldCalleeKeys ...string) {
	for _, oldCalleeKey := range oldCalleeKeys {
		if oldCalleeKey == "" || oldCalleeKey == calleeKey {
			continue
		}
		removeCaller(callers, oldCalleeKey, callerKey)
	}

	existing := callers[calleeKey]
	for _, candidate := range existing {
		if candidate == callerKey {
			return
		}
	}
	callers[calleeKey] = append(existing, callerKey)
}

func removeCaller(callers map[string][]string, calleeKey, callerKey string) {
	existing := callers[calleeKey]
	if len(existing) == 0 {
		return
	}

	filtered := existing[:0]
	for _, candidate := range existing {
		if candidate != callerKey {
			filtered = append(filtered, candidate)
		}
	}

	if len(filtered) == 0 {
		delete(callers, calleeKey)
		return
	}
	callers[calleeKey] = filtered
}

func qualifiedMethodArityKey(pkg, typ, name string) string {
	return pkg + "|" + typ + "|" + methodArityKey(name)
}

func (b *Builder) expandOverloadCandidates(callee FunctionID, methodsByQualifiedArity map[string][]string) []string {
	return methodsByQualifiedArity[qualifiedMethodArityKey(callee.Package, callee.Type, callee.Name)]
}

// referencedOverloads returns the methods a method reference may name:
// the interface it converts to picks the overload, and the reference does not
// say which.
func referencedOverloads(callee FunctionID, methodsByName map[string][]*FunctionDecl) []string {
	var out []string
	for _, fn := range methodsByName[methodLookupName(callee.Name)] {
		if fn.ID.Package == callee.Package && fn.ID.Type == callee.Type && BaseFunctionName(fn.ID.Name) == callee.Name {
			out = append(out, fn.ID.String())
		}
	}
	sort.Strings(out)
	return out
}

// interfaceDispatchAlias is one synthesized interface-dispatch edge target plus
// the interface type that was expanded, so the edge can be classified and
// grouped with its siblings downstream.
type interfaceDispatchAlias struct {
	CalleeKey    string
	DeclaredType string
	// Kind classifies the edge; empty means EdgeKindInterfaceDispatch.
	// EdgeKindExact marks the method a type inherits from its nearest declaring
	// superclass, which a call on that type invokes unless a subtype overrides
	// it. EdgeKindNameOnly marks a candidate whose hierarchy is not fully
	// recorded, kept because nothing proves it is not a subtype.
	Kind EdgeKind
}

func (a interfaceDispatchAlias) kind() EdgeKind {
	if a.Kind == "" {
		return EdgeKindInterfaceDispatch
	}
	return a.Kind
}

// goCrossPackageDispatchCap is the most implementing types in other packages a
// Go interface call links as interface_dispatch. It is a precision bound, not
// a performance one: a small interface such as Close() error is satisfied by
// every closer in the project, so past this many the call cannot be said to
// reach any one of them and the edges are recorded as name_only instead.
const goCrossPackageDispatchCap = 8

// dispatchesToOverrides reports a declaration whose call site dispatches to
// the types that implement it: an interface method anywhere, and in C# an
// abstract method of a class too. C# writes an abstract class where Java
// reaches the same overrides through an interface, and its abstract members
// are the dispatch of the hierarchy as much as an interface's.
func (b *Builder) dispatchesToOverrides(decl *FunctionDecl) bool {
	if decl.Static {
		return false
	}
	if decl.OwnerType == ownerTypeInterface {
		return true
	}
	return b.ecosystem == ecosystemCSharp && decl.Abstract
}

// expandInterfaceDispatch links an interface method call site to the
// implementations in the graph: methods of the same name and arity declared by
// a type that really implements the interface. Java and the other dotted-name
// ecosystems keep the candidate in the interface's namespace root. Go has no
// such root: an implementer in the interface's own package is linked as
// before, one in another package only when its artifact can compile against
// the interface's, the interface has no unexported method, and no more than
// goCrossPackageDispatchCap such types implement it (past that they are
// linked as name_only).
// For Java that is a class whose known extends/implements hierarchy reaches the
// interface (dispatchHierarchy.isSubtype); for Go, a type that declares every
// method of the interface. A class whose recorded ancestry excludes the
// interface is not linked; one whose ancestry is only partly recorded stays
// linked as a name_only edge, since nothing proves it is not an
// implementation, but only when its artifact can compile against the
// interface's (artifact_scope.go). Among one implementing type's
// same-arity overloads, those whose parameter types match the interface
// method's are the override and the others are dropped.
func (b *Builder) expandInterfaceDispatch(
	calleeKey string,
	graph *CallGraph,
	idx dispatchIndexes,
) interfaceDispatchResult {
	calleeDecl, ok := graph.Functions[calleeKey]
	if !ok || !b.dispatchesToOverrides(calleeDecl) {
		return interfaceDispatchResult{}
	}

	paramKey := methodParamCountKey(calleeDecl.ID.Name, len(calleeDecl.Parameters))
	targets := idx.methodsByParamCount[paramKey]
	if len(targets) == 0 {
		return interfaceDispatchResult{}
	}

	hierarchy := idx.hierarchy
	declaredType := interfaceDeclaredType(calleeDecl.ID)
	baseRoot := namespaceRoot(calleeDecl.ID.Package)
	methodName := BaseFunctionName(calleeDecl.ID.Name)
	arity := functionArity(calleeDecl.ID.Name)
	out := interfaceDispatchResult{
		declaredType: declaredType,
		methodName:   methodName,
		arity:        arity,
	}

	// Non-Go single-artifact fast path: when the incomplete-hierarchy name_only
	// pool for (baseRoot, paramKey) exceeds dispatchHubFanoutThreshold, route
	// name_only through the shared hub and only scan proven subtypes / inherited
	// providers for interface_dispatch edges.
	useSharedNameOnly := b.ecosystem != ecosystemGo && idx.singleArtifact && hierarchy != nil &&
		len(idx.incompleteByRootParamCount[nameArityRootKey{nsRoot: baseRoot, methodArity: paramKey}]) > dispatchHubFanoutThreshold

	ownPackageOnly := b.ecosystem == ecosystemGo && hierarchy != nil && hierarchy.goInterfaceHasUnexportedMethod(calleeDecl.ID)
	byOwner := make(map[string][]*FunctionDecl)
	kindByOwner := make(map[string]EdgeKind)

	if useSharedNameOnly {
		ifaceOwner := declOwnerFQN(calleeDecl.ID)
		descendants := hierarchy.descendantSet(ifaceOwner)
		inherited := hierarchy.inheritedProviders(ifaceOwner, calleeDecl)
		for _, m := range targets {
			if m.isIface || m.nsRoot != baseRoot {
				continue
			}
			if !descendants[m.owner] && m.owner != ifaceOwner && !inherited[m.owner] {
				continue
			}
			byOwner[m.owner] = append(byOwner[m.owner], m.decl)
			kindByOwner[m.owner] = EdgeKindInterfaceDispatch
		}
		out.sharedNameOnlyHub = sharedNameOnlyHubID("iface", baseRoot, paramKey, true)
		out.sharedBaseRoot = baseRoot
		out.sharedParamKey = paramKey
	} else {
		for _, m := range targets {
			candidate := m.decl
			if m.isIface {
				continue
			}
			if ownPackageOnly && candidate.ID.Package != calleeDecl.ID.Package {
				continue
			}
			if b.ecosystem == ecosystemGo {
				if !b.artifacts.compilesAgainst(m.owner, declOwnerFQN(calleeDecl.ID)) {
					continue
				}
			} else if m.nsRoot != baseRoot {
				continue
			}
			kind, ok := b.interfaceImplementationKind(hierarchy, candidate.ID, calleeDecl)
			if !ok {
				continue
			}
			if kind == EdgeKindNameOnly && !b.artifacts.compilesAgainst(m.owner, declOwnerFQN(calleeDecl.ID)) {
				continue
			}
			byOwner[m.owner] = append(byOwner[m.owner], candidate)
			kindByOwner[m.owner] = kind
		}
	}

	if b.ecosystem == ecosystemGo {
		demoteCrossPackageOverCap(byOwner, kindByOwner, calleeDecl.ID.Package)
	}

	for owner, candidates := range byOwner {
		kind := kindByOwner[owner]
		for _, candidate := range overridingCandidates(calleeDecl, candidates) {
			alias := interfaceDispatchAlias{CalleeKey: candidate.ID.String(), DeclaredType: declaredType, Kind: kind}
			if kind == EdgeKindNameOnly {
				out.nameOnly = append(out.nameOnly, alias)
			} else {
				out.direct = append(out.direct, alias)
			}
		}
	}
	sort.Slice(out.direct, func(i, j int) bool { return out.direct[i].CalleeKey < out.direct[j].CalleeKey })
	sort.Slice(out.nameOnly, func(i, j int) bool { return out.nameOnly[i].CalleeKey < out.nameOnly[j].CalleeKey })
	return out
}

// demoteCrossPackageOverCap turns the interface_dispatch links to types of
// other packages into name_only when more than goCrossPackageDispatchCap types
// qualify. Types of the interface's own package are never demoted.
func demoteCrossPackageOverCap(byOwner map[string][]*FunctionDecl, kindByOwner map[string]EdgeKind, ifacePkg string) {
	var cross []string
	for owner, candidates := range byOwner {
		if candidates[0].ID.Package != ifacePkg && kindByOwner[owner] == EdgeKindInterfaceDispatch {
			cross = append(cross, owner)
		}
	}
	if len(cross) <= goCrossPackageDispatchCap {
		return
	}
	for _, owner := range cross {
		kindByOwner[owner] = EdgeKindNameOnly
	}
}

// interfaceImplementationKind classifies the type owning candidate against the
// interface owning iface: an implementation (interface_dispatch), possibly one
// (name_only, when its ancestry is not fully recorded), or not one (ok false).
func (b *Builder) interfaceImplementationKind(hierarchy *dispatchHierarchy, candidate FunctionID, ifaceMethod *FunctionDecl) (EdgeKind, bool) {
	iface := ifaceMethod.ID
	if hierarchy == nil {
		return EdgeKindNameOnly, true
	}
	if b.ecosystem == ecosystemGo {
		if hierarchy.implementsStructurally(candidate, iface) {
			return EdgeKindInterfaceDispatch, true
		}
		return "", false
	}
	switch hierarchy.relation(declOwnerFQN(candidate), declOwnerFQN(iface)) {
	case subtypeYes:
		return EdgeKindInterfaceDispatch, true
	case subtypeNo:
		// Not an implementor itself, but an implementor may inherit the
		// method from it.
		if hierarchy.inheritedProviders(declOwnerFQN(iface), ifaceMethod)[declOwnerFQN(candidate)] {
			return EdgeKindInterfaceDispatch, true
		}
		return "", false
	case subtypeUnknown:
		return EdgeKindNameOnly, true
	}
	return EdgeKindNameOnly, true
}

// overridingCandidates keeps, among one type's same-name, same-arity methods,
// those that may override the base method. It compares with the loose
// sameErasedParameters (a type variable on either side matches anything),
// which is safe only because it widens: the real override always matches
// loosely, so a false match merely keeps an extra target. When none matches
// (the graph spells the types differently) all are kept rather than losing
// the override.
func overridingCandidates(base *FunctionDecl, candidates []*FunctionDecl) []*FunctionDecl {
	if len(candidates) < 2 {
		return candidates
	}
	var matching []*FunctionDecl
	for _, candidate := range candidates {
		if sameErasedParameters(base.Parameters, candidate.Parameters) {
			matching = append(matching, candidate)
		}
	}
	if len(matching) == 0 {
		return candidates
	}
	return matching
}

func sameErasedParameters(a, b []FunctionParameter) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		left := stripGenericSuffix(normalizeJavaTypeName(a[i].Type))
		right := stripGenericSuffix(normalizeJavaTypeName(b[i].Type))
		if left == right || left == "" || right == "" || isJavaTypeVariable(left) || isJavaTypeVariable(right) {
			continue
		}
		return false
	}
	return true
}

// interfaceDeclaredType renders the fully-qualified interface type for a method
// ID (e.g. {Package: "dep", Type: "Sink"} -> "dep.Sink").
func interfaceDeclaredType(id FunctionID) string {
	if id.Type == "" {
		return id.Package
	}
	if id.Package == "" {
		return id.Type
	}
	return id.Package + "." + id.Type
}

// expandAbstractClassDispatch resolves a call on a known class that declares no
// method of that name and arity: the Java shape of an abstract intermediate
// class that declares (but does not implement) a method only its concrete
// subclasses override, or of a method inherited from a superclass. It returns
//
//   - the method of the nearest superclass that declares it (Inherited: the
//     static target of the call), and
//   - the overrides declared by real subclasses of the callee's class, found
//     through the known type hierarchy (dispatchHierarchy.isSubtype).
//
// A class with the same method name and arity whose recorded ancestry
// excludes the callee's class, while the callee's own ancestry excludes it, is
// never a target: that is what linked unrelated libraries sharing a namespace
// root. When either ancestry is only partly recorded the candidate stays, as a
// name_only edge, if one of the two artifacts can compile against the other's
// (artifact_scope.go). It does not fire when the callee's class declares
// same-arity overloads of the method (overload selection resolves those) or
// when the class is unknown to the graph, so it stays a narrow "missing
// override" inference instead of a generic name+arity fallback.
func (b *Builder) expandAbstractClassDispatch(
	callee FunctionID,
	graph *CallGraph,
	idx dispatchIndexes,
) abstractDispatchResult {
	if !abstractClassDispatchApplies(callee, graph, idx) {
		return abstractDispatchResult{}
	}

	declaredType := interfaceDeclaredType(callee)
	calleeOwner := declOwnerFQN(callee)
	baseRoot := namespaceRoot(callee.Package)
	methodArity := methodArityKey(callee.Name)
	arity := functionArity(callee.Name)
	calleeComplete := idx.hierarchy.hierarchyComplete(calleeOwner)

	own := ownOverloads(graph, callee, idx)
	// In Java (JLS §8.4.8.2), a class cannot declare a 0-parameter static
	// method while inheriting or being overridden by a 0-parameter instance
	// method of the same name (all 0-arg methods are override-equivalent).
	// Suppress virtual dispatch even when an external supertype leaves
	// calleeComplete false (e.g. generated AWS SDK Model::builder references).
	zeroArityStaticOnly := b.ecosystem == ecosystemJava && arity == 0 && len(own) > 0 && allStatic(own) && !javaObjectInstanceMethods[methodArity]

	rk := nameArityRootKey{nsRoot: baseRoot, methodArity: methodArity}
	var sharedNameOnlyHub FunctionID
	useSharedNameOnly := false
	if !zeroArityStaticOnly && idx.singleArtifact && idx.hierarchy != nil {
		if !calleeComplete && len(idx.classByRootArity[rk]) > dispatchHubFanoutThreshold {
			useSharedNameOnly = true
			sharedNameOnlyHub = sharedNameOnlyHubID("abs", baseRoot, methodArity, false)
		} else if calleeComplete && len(idx.incompleteClassByRootArity[rk]) > dispatchHubFanoutThreshold {
			useSharedNameOnly = true
			sharedNameOnlyHub = sharedNameOnlyHubID("abs", baseRoot, methodArity, true)
		}
	}

	c := classifyAbstractCandidatesFast(callee, calleeOwner, baseRoot, methodArity, idx, b.artifacts, calleeComplete, b.ecosystem == ecosystemNode, useSharedNameOnly)
	overrides, heuristic := c.overrides, c.heuristic

	inherited := inheritedMethods(graph, idx.hierarchy, calleeOwner, c.inheritedByOwner, own)
	// java.lang.Object's instance methods are inherited by every class but
	// never appear among the graph's declarations.
	nonStaticAncestor := c.nonStaticAncestor || (b.ecosystem == ecosystemJava && javaObjectInstanceMethods[methodArity])
	// A call on a class whose own overloads of this name are all static,
	// whose ancestry is fully recorded, and none of whose ancestors (classes
	// or interfaces) declares an instance method of this name and arity is
	// bound at compile time: no subtype override can be the target. An
	// incomplete ancestry may hide an inherited instance method (a JDK or
	// library base class), so dispatch then proceeds as usual (except for
	// zero-arity static methods in Java per JLS §8.4.8.2 above).
	if zeroArityStaticOnly || (len(own) > 0 && allStatic(own) && calleeComplete && !nonStaticAncestor) {
		overrides, heuristic = nil, nil
		useSharedNameOnly = false
		sharedNameOnlyHub = FunctionID{}
	}
	sort.Strings(overrides)
	sort.Strings(heuristic)
	res := abstractDispatchResult{
		declaredType: declaredType,
		methodName:   BaseFunctionName(callee.Name),
		arity:        arity,
	}
	if len(inherited) > 0 {
		res.inherited = make([]interfaceDispatchAlias, 0, len(inherited))
		for _, k := range inherited {
			res.inherited = append(res.inherited, interfaceDispatchAlias{CalleeKey: k, DeclaredType: declaredType, Kind: EdgeKindExact})
		}
	}
	if len(overrides) > 0 {
		res.overrides = make([]interfaceDispatchAlias, 0, len(overrides))
		for _, k := range overrides {
			res.overrides = append(res.overrides, interfaceDispatchAlias{CalleeKey: k, DeclaredType: declaredType})
		}
	}
	if useSharedNameOnly {
		res.sharedNameOnlyHub = sharedNameOnlyHub
		res.sharedNameOnlyIncomplete = calleeComplete
		res.sharedNameOnlyBaseRoot = baseRoot
		res.sharedNameOnlyKey = methodArity
	} else if len(heuristic) > 0 {
		res.heuristic = make([]interfaceDispatchAlias, 0, len(heuristic))
		for _, k := range heuristic {
			res.heuristic = append(res.heuristic, interfaceDispatchAlias{CalleeKey: k, DeclaredType: declaredType, Kind: EdgeKindNameOnly})
		}
	}
	return res
}

// classifyAbstractCandidatesFast resolves inherited methods via ancestors,
// proven subtype overrides via descendants, and name_only heuristic candidates
// only when not delegated to a shared single-artifact hub.
func classifyAbstractCandidatesFast(
	callee FunctionID,
	calleeOwner, baseRoot, methodArity string,
	idx dispatchIndexes,
	artifacts *artifactScope,
	calleeComplete, moduleFiles, useSharedNameOnly bool,
) abstractCandidates {
	hierarchy := idx.hierarchy
	ancestors := hierarchy.ancestorSet(calleeOwner)
	c := abstractCandidates{inheritedByOwner: make(map[string][]string)}

	// 1. Inherited methods from recorded ancestors: O(|ancestors|).
	for anc := range ancestors {
		for _, m := range idx.methodsByOwnerArity[anc][methodArity] {
			c.inheritedByOwner[anc] = append(c.inheritedByOwner[anc], m.key)
			c.nonStaticAncestor = c.nonStaticAncestor || !m.decl.Static
		}
	}

	// 2. Proven subtype overrides via recorded descendants: O(|descendants|).
	descendants := hierarchy.descendantSet(calleeOwner)
	for sub := range descendants {
		if ancestors[sub] {
			continue
		}
		for _, m := range idx.methodsByOwnerArity[sub][methodArity] {
			if !m.isClass {
				continue
			}
			if m.decl.ID.Type == callee.Type && m.decl.ID.Package == callee.Package {
				continue
			}
			sameRoot := m.nsRoot == baseRoot
			if !sameRoot {
				if !moduleFiles || !hierarchy.importProvenSubtype(m.owner, calleeOwner) {
					continue
				}
			}
			c.overrides = append(c.overrides, m.key)
		}
	}

	if useSharedNameOnly {
		return c
	}

	// 3. Heuristic (name_only) candidates in the same namespace root.
	rk := nameArityRootKey{nsRoot: baseRoot, methodArity: methodArity}
	var pool []indexedMethod
	if calleeComplete {
		pool = idx.incompleteClassByRootArity[rk]
	} else {
		pool = idx.classByRootArity[rk]
	}
	for _, m := range pool {
		if ancestors[m.owner] || descendants[m.owner] {
			continue
		}
		if m.decl.ID.Type == callee.Type && m.decl.ID.Package == callee.Package {
			continue
		}
		if artifacts.related(m.owner, calleeOwner) {
			c.heuristic = append(c.heuristic, m.key)
		}
	}
	return c
}

// abstractCandidates sorts an abstract-class expansion's same-name candidates.
type abstractCandidates struct {
	inheritedByOwner  map[string][]string
	overrides         []string
	heuristic         []string
	nonStaticAncestor bool
}

// abstractClassDispatchApplies gates expandAbstractClassDispatch to calls on a
// known type that declares no method of the callee's name and arity: a class
// with a declared method, or any type the Java source declares. The second
// admits an interface, whose inherited method is a superinterface's and whose
// implementations are its implementing classes', and a type declaring no
// method at all: oauth2-oidc-sdk calls process on nimbus-jose-jwt's
// ConfigurableJWTProcessor, an empty interface extending JWTProcessor.
func abstractClassDispatchApplies(callee FunctionID, graph *CallGraph, idx dispatchIndexes) bool {
	if callee.Type == "" {
		return false
	}
	// Constructors and static initializers never dispatch virtually: `new Foo()`
	// invokes exactly Foo.<init>, regardless of hierarchy. Without this guard, a
	// constructor call whose exact declaration is missing from the graph (implicit
	// default constructor, unparsed overload) fans out to EVERY same-arity
	// constructor in the namespace root — on the bcprov corpus that synthesized
	// 6.58M of the graph's 7.16M edges, all semantically impossible.
	if base := BaseFunctionName(callee.Name); base == constructorMethodName || base == clinitMethodName {
		return false
	}
	if _, declared := graph.Functions[callee.String()]; declared {
		return false
	}
	if idx.knownClassTypes[callee.Package+"|"+callee.Type] {
		return true
	}
	_, declared := graph.SourceSupertypes[declOwnerFQN(callee)]
	return declared
}

// javaObjectInstanceMethods are java.lang.Object's instance methods by
// "name#arity" key.
var javaObjectInstanceMethods = map[string]bool{
	"equals#1": true, "hashCode#0": true, "toString#0": true, "getClass#0": true,
	"clone#0": true, "finalize#0": true, "notify#0": true, "notifyAll#0": true,
	"wait#0": true, "wait#1": true, "wait#2": true,
}

// ownOverloads returns the callee's class's own same-name, same-arity
// declarations.
func ownOverloads(graph *CallGraph, callee FunctionID, idx dispatchIndexes) []*FunctionDecl {
	return declsOf(graph, idx.methodsByQualifiedArity[qualifiedMethodArityKey(callee.Package, callee.Type, callee.Name)])
}

func declsOf(graph *CallGraph, keys []string) []*FunctionDecl {
	decls := make([]*FunctionDecl, 0, len(keys))
	for _, key := range keys {
		if fn := graph.Functions[key]; fn != nil {
			decls = append(decls, fn)
		}
	}
	return decls
}

// allStatic reports whether every declaration is static (true when empty).
func allStatic(decls []*FunctionDecl) bool {
	for _, fn := range decls {
		if !fn.Static {
			return false
		}
	}
	return true
}

// notOverridden keeps the keys of one ancestor level whose erased signature
// no nearer kept declaration already has, returning them and their decls.
func notOverridden(graph *CallGraph, hierarchy *dispatchHierarchy, level []string, nearer []*FunctionDecl) ([]string, []*FunctionDecl) {
	var keys []string
	var decls []*FunctionDecl
	for _, key := range level {
		fn := graph.Functions[key]
		if fn != nil && hierarchy.declaresOverride(nearer, fn) {
			continue
		}
		keys = append(keys, key)
		if fn != nil {
			decls = append(decls, fn)
		}
	}
	return keys, decls
}

// inheritedMethods returns the methods owner inherits from its ancestors,
// walked breadth-first: every ancestor's same-name, same-arity declarations,
// minus any whose erased signature owner itself (own) or a nearer class
// already declares (that one overrides or hides it). An overload declared further up is inherited too, so it is
// kept even when a nearer class declares a different overload of the name;
// call-site overload selection then chooses among them.
func inheritedMethods(graph *CallGraph, hierarchy *dispatchHierarchy, owner string, byOwner map[string][]string, own []*FunctionDecl) []string {
	if len(byOwner) == 0 {
		return nil
	}
	var kept []string
	// The class's own declarations override (or, for static ones, hide) an
	// ancestor's with the same erased signature.
	keptDecls := append([]*FunctionDecl(nil), own...)
	seen := map[string]bool{owner: true}
	frontier := []string{owner}
	for depth := 0; depth < hierarchyMaxDepth && len(frontier) > 0; depth++ {
		var next, level []string
		for _, current := range frontier {
			for _, parent := range hierarchy.parents[current] {
				if seen[parent] {
					continue
				}
				seen[parent] = true
				level = append(level, byOwner[parent]...)
				next = append(next, parent)
			}
		}
		levelKept, levelDecls := notOverridden(graph, hierarchy, level, keptDecls)
		kept = append(kept, levelKept...)
		keptDecls = append(keptDecls, levelDecls...)
		frontier = next
	}
	sort.Strings(kept)
	return kept
}

// selectInheritedOverloads applies call-site overload selection to the
// inherited targets of an abstract-class expansion; overrides pass through.
func selectInheritedOverloads(graph *CallGraph, call *FunctionCall, caller *FunctionDecl, aliases []interfaceDispatchAlias, selector *overloadSelector) []interfaceDispatchAlias {
	var inherited []string
	for _, alias := range aliases {
		if alias.Kind == EdgeKindExact {
			inherited = append(inherited, alias.CalleeKey)
		}
	}
	if len(inherited) < 2 || selector == nil {
		return aliases
	}
	keep := make(map[string]bool)
	for _, key := range selector.selectOverloads(graph, call, caller, inherited) {
		keep[key] = true
	}
	out := make([]interfaceDispatchAlias, 0, len(aliases))
	for _, alias := range aliases {
		if alias.Kind != EdgeKindExact || keep[alias.CalleeKey] {
			out = append(out, alias)
		}
	}
	return out
}

// expandFluentFallback links unresolved fluent-chain calls (foo().bar().baz()) to
// candidate methods by deriving namespace root from the chain's root static call.
func (b *Builder) expandFluentFallback(
	call *FunctionCall,
	graph *CallGraph,
	methodsByName map[string][]*FunctionDecl,
) []string {
	rootPkg, targets := b.fluentFallbackContext(call, graph, methodsByName)
	if rootPkg == "" || len(targets) == 0 {
		return nil
	}

	scoredTargets := scoreFluentFallbackTargets(call, rootPkg, targets)
	if len(scoredTargets) == 0 {
		return nil
	}
	sort.SliceStable(scoredTargets, func(i, j int) bool {
		if scoredTargets[i].score == scoredTargets[j].score {
			return scoredTargets[i].key < scoredTargets[j].key
		}
		return scoredTargets[i].score > scoredTargets[j].score
	})

	limit := min(6, len(scoredTargets))
	results := make([]string, 0, limit)
	for i := 0; i < limit; i++ {
		results = append(results, scoredTargets[i].key)
	}
	return results
}

func (b *Builder) fluentFallbackContext(
	call *FunctionCall,
	graph *CallGraph,
	methodsByName map[string][]*FunctionDecl,
) (string, []*FunctionDecl) {
	calleeKey := call.Callee.String()
	if _, ok := graph.Functions[calleeKey]; ok || !strings.Contains(call.Raw, ").") {
		return "", nil
	}

	rootType, rootMethod, ok := parseFluentRoot(call.Raw)
	if !ok {
		return "", nil
	}
	rootPkg := resolveRootPackage(rootType, rootMethod, methodsByName)
	if rootPkg == "" {
		return "", nil
	}

	targets := methodsByName[methodLookupName(call.Callee.Name)]
	if len(targets) == 0 {
		return "", nil
	}
	return rootPkg, targets
}

type scoredFluentTarget struct {
	key   string
	score int
}

func scoreFluentFallbackTargets(call *FunctionCall, rootPkg string, targets []*FunctionDecl) []scoredFluentTarget {
	rootNS := namespaceRoot(rootPkg)
	scoredTargets := make([]scoredFluentTarget, 0, len(targets))
	for _, candidate := range targets {
		if !matchesFluentFallbackCandidate(call, rootNS, candidate) {
			continue
		}
		scoredTargets = append(scoredTargets, scoredFluentTarget{
			key:   candidate.ID.String(),
			score: fluentFallbackScore(call, rootPkg, candidate),
		})
	}
	return scoredTargets
}

func matchesFluentFallbackCandidate(call *FunctionCall, rootNS string, candidate *FunctionDecl) bool {
	if len(call.Arguments) > 0 && len(candidate.Parameters) != len(call.Arguments) {
		return false
	}
	return namespaceRoot(candidate.ID.Package) == rootNS
}

func fluentFallbackScore(call *FunctionCall, rootPkg string, candidate *FunctionDecl) int {
	score := 1
	if candidate.ID.Package == rootPkg {
		score += 2
	}
	if strings.HasSuffix(candidate.ID.Type, "Builder") {
		score++
	}
	if strings.Contains(call.Raw, "SignatureAlgorithm.") && strings.Contains(candidate.ID.Package, "io.jsonwebtoken") {
		score += 2
	}
	return score
}

func parseFluentRoot(raw string) (rootType, rootMethod string, ok bool) {
	firstDot := strings.Index(raw, ".")
	if firstDot <= 0 || firstDot >= len(raw)-1 {
		return "", "", false
	}
	rootType = strings.TrimSpace(raw[:firstDot])
	rest := raw[firstDot+1:]
	openParen := strings.Index(rest, "(")
	if openParen <= 0 {
		return "", "", false
	}
	rootMethod = strings.TrimSpace(rest[:openParen])
	if rootType == "" || rootMethod == "" || strings.Contains(rootType, "(") {
		return "", "", false
	}
	return rootType, rootMethod, true
}

func resolveRootPackage(rootType, rootMethod string, methodsByName map[string][]*FunctionDecl) string {
	candidates := methodsByName[rootMethod]
	if len(candidates) == 0 {
		return ""
	}

	var pkg string
	for _, fn := range candidates {
		if methodLookupName(fn.ID.Name) != rootMethod || fn.ID.Type != rootType {
			continue
		}
		if pkg == "" {
			pkg = fn.ID.Package
			continue
		}
		if pkg != fn.ID.Package {
			// Ambiguous root package, skip fallback.
			return ""
		}
	}
	return pkg
}

func namespaceRoot(pkg string) string {
	sep := "."
	if strings.Contains(pkg, "/") && !strings.Contains(pkg, ".") {
		sep = "/"
	}

	parts := strings.Split(pkg, sep)
	if len(parts) >= 2 {
		return parts[0] + sep + parts[1]
	}
	return pkg
}

// resolveFluentChainsByReturnType improves call resolution for fluent chains
// by propagating return types through chained calls.
//
// For a chain like Jwts.builder().setId(id).signWith(algo, key):
//   - Jwts.builder() is resolved → its ReturnType is "JwtBuilder"
//   - .setId(id) was unresolved → now we look for JwtBuilder.setId in the graph
//   - .signWith(algo, key) was unresolved → JwtBuilder.signWith in the graph
//
// This rewrites FunctionCall.Callee for matched calls, making them resolvable
// for parameter type extraction and caller index linking.
func resolveFluentChainsByReturnType(graph *CallGraph) {
	totalResolved := 0
	for pass := range 10 { // max 10 iterations to prevent infinite loops
		typePackages := buildTypePackageIndex(graph)
		methodsByQualifiedArity := indexMethodsByQualifiedArity(graph)
		resolved := 0
		for _, fn := range graph.Functions {
			resolved += resolveFluentCallsInFunction(fn, graph, typePackages, methodsByQualifiedArity)
		}
		totalResolved += resolved
		if resolved == 0 {
			break // fixed point reached
		}
		_ = pass
	}

	if totalResolved > 0 {
		log.Info().Int("resolved", totalResolved).Msg("Resolved fluent chain calls via return types")
	}
}

// propagatePythonTypesThroughChains re-runs Python assigned-variable
// propagation after chain resolution. The type resolver already propagated,
// but before chain links were typed, so `padder = PKCS7(128).padder()` bound
// nothing and `padder.update(..)` stayed keyed on the local name. A chain
// whose receiver was bound by the previous statement's chain, as in
// consecutive `builder = builder.a(..).b(..)` lines, can only be typed after
// that binding exists, so the two passes alternate until chain resolution
// rewrites nothing new. Each round types one more statement of such a run;
// the cap guards against a rewrite cycle.
func propagatePythonTypesThroughChains(graph *CallGraph, kb *contracts.KnowledgeBase) {
	propagatePythonAssignedVarTypes(graph, kb)
	for range 10 {
		if resolveFluentChainCalleesByContract(graph, kb) == 0 {
			break
		}
		propagatePythonAssignedVarTypes(graph, kb)
	}
	// A field or module-level object bound to a chain's result
	// (`self.c = Session().client(..)`) is typed once the chain is.
	typePythonSelfFieldReceivers(graph, kb)
}

// resolveFluentChainCalleesByContract corrects the callees of fluent method-chain
// links using the contract KB. The parser resolves constructor-rooted chains and
// typed-variable receivers, but a chain rooted at a static/library call such as
// `Password.hash(p).addRandomSalt().withBcrypt()` leaves its intermediate links
// untyped — resolveCallee then mis-guesses them against wildcard imports.
//
// Using the ChainID grouping recorded by the parser, this pass walks each chain
// innermost-first, seeds the receiver type from the root link's KB return type,
// and rewrites each subsequent link to <receiverType>.method when the KB knows
// that method, propagating the contract return type to the next link. It is
// conservative: a link is only rewritten when the KB confirms the method exists
// on the propagated receiver type, so chains the KB does not describe are left
// untouched.
func resolveFluentChainCalleesByContract(graph *CallGraph, kb *contracts.KnowledgeBase) int {
	if kb == nil {
		return 0
	}
	// The reconciliation below writes resolved edges into the caller index.
	// BuildFromDirectories always initializes it, but callers that invoke this
	// pass on a hand-built graph (unit tests) may not — guard against a nil map.
	if graph.Callers == nil {
		graph.Callers = make(map[string][]string)
	}
	resolved := 0
	for callerKey, fn := range graph.Functions {
		resolved += resolveChainCalleesInFunction(graph, callerKey, fn, kb)
	}
	if resolved > 0 {
		log.Info().Int("resolved", resolved).Msg("Resolved fluent chain link callees via contract KB")
	}
	return resolved
}

func resolveChainCalleesInFunction(graph *CallGraph, callerKey string, fn *FunctionDecl, kb *contracts.KnowledgeBase) int {
	chains := make(map[string][]int)
	order := make([]string, 0)
	for i := range fn.Calls {
		cid := fn.Calls[i].ChainID
		if cid == "" {
			continue
		}
		if _, seen := chains[cid]; !seen {
			order = append(order, cid)
		}
		chains[cid] = append(chains[cid], i)
	}

	resolved := 0
	oldKeys := make(map[string]bool)
	for _, cid := range order {
		idxs := chains[cid]
		if len(idxs) < 2 {
			continue
		}
		// Order links innermost-first: an outer link's Raw strictly contains the
		// inner link's Raw as a prefix, so Raw length is monotonic with depth.
		sort.SliceStable(idxs, func(a, b int) bool {
			return len(fn.Calls[idxs[a]].Raw) < len(fn.Calls[idxs[b]].Raw)
		})
		resolved += resolveChainLinkCallees(graph, callerKey, fn, idxs, kb, oldKeys)
	}
	reconcileRewrittenCallers(graph, callerKey, fn, oldKeys)
	return resolved
}

func resolveChainLinkCallees(graph *CallGraph, callerKey string, fn *FunctionDecl, idxs []int, kb *contracts.KnowledgeBase, oldKeys map[string]bool) int {
	// Seed the receiver type from the root (innermost) link's KB return type.
	rootCall := &fn.Calls[idxs[0]]
	rootFQN, rootArity := splitMethodArity(&rootCall.Callee)
	// C++, Go and Node callee names carry no arity suffix, so the contract
	// key's arity has to come from the call site. For Go the argument count is
	// the arity exactly: the language has no overloading.
	if calleeNamesCarryNoArity(kb.Ecosystem) && rootArity < 0 {
		rootArity = len(rootCall.Arguments)
	}
	rootContracts := kb.ContractsForTolerant(rootFQN, rootArity)
	if len(rootContracts) == 0 && kb.Ecosystem == ecosystemCPP && rootCall.Callee.Type != "" && rootCall.Callee.Linkage != LinkageInternal && callResultCallee(graph, &rootCall.Callee, rootArity) == nil {
		rootContracts = kb.ContractsFor(cppContractMethod(&rootCall.Callee), rootArity)
	}
	currentType := unconditionalContractReturn(rootContracts)

	resolved := 0
	for pos := 1; pos < len(idxs); pos++ {
		if currentType == "" {
			break
		}
		call := &fn.Calls[idxs[pos]]
		ctrs, base, arity := chainLinkContracts(kb, currentType, call)
		if len(ctrs) == 0 {
			// Not a known method of the propagated type: leave this link
			// untouched (no guessing), but keep walking the chain. Fluent
			// builder methods return their receiver, so carrying the current
			// receiver type forward lets the downstream contracted links
			// (e.g. the terminal build()) still resolve instead of being
			// orphaned by one unmodeled link. currentType is only ever a
			// KB-confirmed type here, never an invented one.
			continue
		}
		pkg, typ := splitQualifiedTypeName(currentType)
		name := fmt.Sprintf("%s#%d", base, arity)
		switch kb.Ecosystem {
		case ecosystemGo, ecosystemNode:
			// Go and Node declarations carry no arity suffix, so the rewritten
			// identity must not either.
			name = base
		case ecosystemRust:
			// Rust separates module path from type with "::", not ".", so the
			// Java-shaped split above puts the WHOLE path in the type field and
			// leaves the package empty -- `.schannel::tls_stream::Builder.connect`
			// instead of `schannel::tls_stream.Builder.connect`, which joins
			// nothing. Rust callee names carry no arity suffix either, for the
			// same reason Go's do not.
			pkg, typ = splitRustQualifiedTypeName(currentType)
			name = base
		}
		rewritten := FunctionID{Package: pkg, Type: typ, Name: name}
		oldKey := call.Callee.String()
		if newKey := rewritten.String(); newKey != oldKey {
			call.Callee = rewritten
			// Reconcile the caller index with the rewrite. buildCallerIndex ran in
			// Phase 1 with the pre-resolution (messy, name-only fallback) key; move
			// this caller to the resolved key and record it as an exact edge so the
			// fragment export and the stitcher see the clean KB-resolved target
			// instead of the stale fallback. Without this the index and the
			// FunctionCall.Callee diverge and the exported edge carries a synthesized
			// key with no object identity.
			if kb.Ecosystem == ecosystemNode {
				// A Node caller-local key is shared by every call of the method
				// name in the function: drop only this call's site, and the
				// caller once no call targets the key, or an export keeps a
				// copy of the call under the old key with another call's data.
				dropCallEdgeResolution(graph, callerKey, oldKey, call)
				oldKeys[oldKey] = true
				addCaller(graph.Callers, newKey, callerKey)
			} else {
				addCaller(graph.Callers, newKey, callerKey, oldKey)
			}
			recordCallEdgeResolution(graph, callerKey, newKey, EdgeKindExact, "", call)
			resolved++
		}
		currentType = unconditionalContractReturn(ctrs)
	}
	return resolved
}

// calleeNamesCarryNoArity reports whether an ecosystem's parser names a callee
// without the "#arity" suffix, leaving the arity to the call site.
func calleeNamesCarryNoArity(ecosystem string) bool {
	return ecosystem == ecosystemCPP || ecosystem == ecosystemGo || ecosystem == ecosystemNode
}

// chainLinkContracts looks up the contracts for one fluent-chain link on the
// propagated receiver type, applying the ecosystem-specific arity rules:
// C++ falls back to the literal argument count when the callee name carries no
// arity, and Java retries a varargs-collapsed lookup on an exact-arity miss —
// the KB models a Java varargs parameter as one slot (protocols(String...) is
// keyed at arity 1) while the parser emits the call at its literal top-level
// argument count (.protocols("a", "b") -> arity 2). Returns the matched
// contracts plus the method base name and the arity the link resolves at (the
// contract's declared arity when the varargs fallback matched).
func chainLinkContracts(kb *contracts.KnowledgeBase, currentType string, call *FunctionCall) ([]contracts.Contract, string, int) {
	base, arity := methodBaseArity(call.Callee.Name)
	if calleeNamesCarryNoArity(kb.Ecosystem) && arity < 0 {
		arity = len(call.Arguments)
	}
	ctrs := kb.ContractsForTolerant(currentType+"."+base, arity)
	if len(ctrs) == 0 && kb.Ecosystem == ecosystemGo {
		// The Go KBs key a method on a type in FunctionID.String() form —
		// `crypto/cipher.(AEAD).Seal` — because a Go package path may itself
		// contain dots, so the flat `pkg.Type.method` spelling is ambiguous.
		ctrs = kb.ContractsForTolerant(goContractMethod(currentType, base), arity)
	}
	if len(ctrs) == 0 && kb.Ecosystem == ecosystemJava {
		ctrs, arity = javaVarargsChainContracts(kb, currentType+"."+base, arity)
	}
	return ctrs, base, arity
}

// resolveGoAssignedVarCallees types Go method calls whose receiver was bound by
// a `:=` from a KB-known producer:
//
//	gcm, _ := cipher.NewGCM(block)   // contract: returns crypto/cipher.AEAD
//	gcm.Seal(nil, nonce, data, nil)  // was app.Seal — now crypto/cipher.(AEAD).Seal
//
// Go declares locals with `:=` almost exclusively and carries no type
// annotation to read, so the per-file pass cannot type these receivers; the
// producer's return type only exists here, where the KB is loaded. This is the
// Go counterpart of the Python assigned-var propagation pass.
//
// Conservative on two axes: a variable assigned twice with DIFFERENT known
// types in one function is skipped outright — the per-function map cannot see
// block scope, and guessing here is how an AES receiver gets reported as a Mac.
// And only a callee that resolves to nothing (no declaration, receiver typed by
// nobody) is rewritten, never one that already joined a real declaration.
func resolveGoAssignedVarCallees(graph *CallGraph, kb *contracts.KnowledgeBase, ecosystem string) {
	if kb == nil || ecosystem != ecosystemGo {
		return
	}
	corpus := make(map[string]bool)
	for _, fn := range graph.Functions {
		corpus[fn.ID.Package] = true
	}
	resolved := 0
	// To a fixed point: typing one receiver can reveal the producer of the
	// next — `id, _ := age.GenerateX25519Identity(); r := id.Recipient();
	// r.Wrap(fileKey)` needs id's type before r's producer is even known.
	// Four passes bound the deepest chain any real code showed.
	for range 4 {
		pass := 0
		for callerKey, fn := range graph.Functions {
			pass += resolveGoChainLinkCallees(graph, callerKey, fn, kb, corpus)
			pass += resolveGoAssignedVarCalleesInFunction(graph, callerKey, fn, kb)
		}
		resolved += pass
		if pass == 0 {
			break
		}
	}
	if resolved > 0 {
		log.Info().Int("resolved", resolved).Msg("Resolved Go assigned-var receivers via contract KB")
	}
}

// resolveGoAssignedVarCalleesInFunction rewrites one function's receiver-typed
// calls. The KB-typed receiver wins even when the fallback key coincides with a
// real declaration: `block.Encrypt(...)` with block typed crypto/cipher.Block
// by its producer's contract is a method call on that value, never a call to a
// same-package function that happens to be named Encrypt. The old keys are
// reconciled after the loop so a caller that ALSO calls that plain function
// keeps its edge.
func resolveGoAssignedVarCalleesInFunction(graph *CallGraph, callerKey string, fn *FunctionDecl, kb *contracts.KnowledgeBase) int {
	varTypes := goAssignedVarContractTypes(graph, fn, kb)
	if len(varTypes) == 0 {
		return 0
	}
	resolved := 0
	oldKeys := make(map[string]bool)
	for i := range fn.Calls {
		call := &fn.Calls[i]
		if call.ReceiverVar == "" || call.Callee.Type != "" {
			continue
		}
		receiverType, ok := varTypes[call.ReceiverVar]
		if !ok {
			continue
		}
		// A pointer marker in the type ("*filippo.io/age.X25519Identity")
		// belongs to the TYPE side of the identity, never to the package:
		// methods are keyed pkg.(*Type).name.
		core := strings.TrimSpace(receiverType)
		ptr := ""
		for strings.HasPrefix(core, "*") {
			ptr = "*"
			core = core[1:]
		}
		pkg, typ := splitQualifiedTypeName(core)
		if pkg == "" || typ == "" {
			continue
		}
		oldKeys[call.Callee.String()] = true
		dropCallEdgeResolution(graph, callerKey, call.Callee.String(), call)
		rewritten := FunctionID{Package: pkg, Type: ptr + typ, Name: call.Callee.Name}
		if _, ok := graph.Functions[rewritten.String()]; !ok {
			// Go keys a pointer-receiver method under (*Type) and a value one
			// under (Type); a variable of either form can call both, so prefer
			// whichever spelling actually has a declaration.
			toggled := "*" + typ
			if ptr != "" {
				toggled = typ
			}
			other := FunctionID{Package: pkg, Type: toggled, Name: call.Callee.Name}
			if _, ok := graph.Functions[other.String()]; ok {
				rewritten = other
			}
		}
		call.Callee = rewritten
		addCaller(graph.Callers, call.Callee.String(), callerKey)
		recordCallEdgeResolution(graph, callerKey, call.Callee.String(), EdgeKindExact, "", call)
		resolved++
	}
	reconcileRewrittenCallers(graph, callerKey, fn, oldKeys)
	return resolved
}

// reconcileRewrittenCallers drops the caller's edge to each pre-rewrite key
// that no remaining call in the function still targets.
func reconcileRewrittenCallers(graph *CallGraph, callerKey string, fn *FunctionDecl, oldKeys map[string]bool) {
	for oldKey := range oldKeys {
		still := false
		for i := range fn.Calls {
			if fn.Calls[i].Callee.String() == oldKey {
				still = true
				break
			}
		}
		if !still {
			removeCaller(graph.Callers, oldKey, callerKey)
		}
	}
}

// goAssignedVarContractTypes maps each variable a function binds via `:=` to
// the KB return type of its producer, dropping any variable whose assignments
// disagree.
func goAssignedVarContractTypes(graph *CallGraph, fn *FunctionDecl, kb *contracts.KnowledgeBase) map[string]string {
	types := make(map[string]string)
	conflicted := make(map[string]bool)
	for i := range fn.Calls {
		call := &fn.Calls[i]
		if call.AssignedVar == "" || conflicted[call.AssignedVar] {
			continue
		}
		ret := goCallResultType(graph, call, kb)
		if ret == "" {
			continue
		}
		if prev, seen := types[call.AssignedVar]; seen && prev != ret {
			conflicted[call.AssignedVar] = true
			delete(types, call.AssignedVar)
			continue
		}
		types[call.AssignedVar] = ret
	}
	return types
}

// goCallResultType is the type of the value a Go call returns, as
// `[*]<import path>.<Type>`: the KB return type of its callee, else the
// declared result of an in-corpus callee, else the declared result the source
// resolver reads from the callee's package. "" when none of them knows it.
func goCallResultType(graph *CallGraph, call *FunctionCall, kb *contracts.KnowledgeBase) string {
	fqn, arity := splitMethodArity(&call.Callee)
	if arity < 0 {
		arity = len(call.Arguments)
	}
	if call.Callee.Type != "" {
		fqn = FunctionID{Package: call.Callee.Package, Type: call.Callee.Type, Name: BaseFunctionName(call.Callee.Name)}.String()
	}
	ret := unconditionalContractReturn(kb.ContractsForTolerant(fqn, arity))
	if ret == "" {
		// In-corpus producer: use its declared return type. `s := newServer()`
		// has no contract — the type only exists on the declaration, which the
		// per-file pass could not see and this builder pass can.
		if decl, ok := graph.Functions[call.Callee.String()]; ok {
			ret = goReceiverTypeFromReturn(decl)
		}
	}
	if ret == "" {
		// A producer in a package the resolver reads: its declared result.
		ret = goReceiverTypeOf(graph.goSourceTypes.resultType(call.Callee))
	}
	return ret
}

// resolveGoChainLinkCallees types the links of a Go method chain from the
// result of the link before it, the way resolveGoAssignedVarCalleesInFunction
// types a call on a local bound from that result:
//
//	jwt.NewParser().ParseUnverified(tok, claims)  // was ParseUnverified, untyped
//	p := jwt.NewParser(); p.ParseUnverified(...)  // already (*jwt.Parser).ParseUnverified
//
// The parser emits every link after the first with an empty callee, since
// its receiver is the previous link's result, and the KB chain pass types it
// only when contracts describe both. Here the previous link's result type
// comes from the same sources as a bound local's (goCallResultType): the
// KB, an in-corpus declaration, or the source resolver. A link whose
// receiver type is unknown stops the walk; a type of a package the graph
// declares types a link only when that package declares the method, so a
// type parameter or a promoted method keeps the link untyped.
func resolveGoChainLinkCallees(graph *CallGraph, callerKey string, fn *FunctionDecl, kb *contracts.KnowledgeBase, corpus map[string]bool) int {
	chains := make(map[string][]int)
	for i := range fn.Calls {
		if cid := fn.Calls[i].ChainID; cid != "" {
			chains[cid] = append(chains[cid], i)
		}
	}
	resolved := 0
	oldKeys := make(map[string]bool)
	for _, idxs := range chains {
		if len(idxs) < 2 {
			continue
		}
		// Innermost first: an outer link's Raw contains the inner link's.
		sort.SliceStable(idxs, func(a, b int) bool {
			return len(fn.Calls[idxs[a]].Raw) < len(fn.Calls[idxs[b]].Raw)
		})
		// A root with no callee identity (`s.c.F()`, a selector this pass
		// cannot type) returns nothing known; a bare call (`newServer()`) in
		// a package with no import path has an empty package too.
		receiver := ""
		if root := &fn.Calls[idxs[0]]; root.Callee.Package != "" || root.Callee.Type != "" || root.Raw == root.Callee.Name {
			receiver = goCallResultType(graph, root, kb)
		}
		for _, i := range idxs[1:] {
			call := &fn.Calls[i]
			if call.Callee.Package == "" && call.Callee.Type == "" && call.ReceiverVar == "" &&
				call.FieldReceiver == nil && call.GoPackageValue == "" {
				id, ok := goChainLinkCallee(graph, receiver, call.Callee.Name, corpus)
				if !ok {
					break
				}
				oldKeys[call.Callee.String()] = true
				dropCallEdgeResolution(graph, callerKey, call.Callee.String(), call)
				call.Callee = id
				addCaller(graph.Callers, call.Callee.String(), callerKey)
				recordCallEdgeResolution(graph, callerKey, call.Callee.String(), EdgeKindExact, "", call)
				resolved++
			}
			receiver = goCallResultType(graph, call, kb)
		}
	}
	reconcileRewrittenCallers(graph, callerKey, fn, oldKeys)
	return resolved
}

// goChainLinkCallee is the identity of method name on a value of receiver,
// spelled as goMethodOn spells it. Not ok when receiver is unknown or names a
// type of a package the graph declares (corpus) that has no such method.
func goChainLinkCallee(graph *CallGraph, receiver, name string, corpus map[string]bool) (FunctionID, bool) {
	if receiver == "" || name == "" {
		return FunctionID{}, false
	}
	if pkg, typ := splitQualifiedTypeName(strings.TrimLeft(receiver, "*")); pkg == "" || typ == "" {
		return FunctionID{}, false
	}
	id := goMethodOn(graph, receiver, name)
	if corpus[id.Package] && graph.Functions[id.String()] == nil {
		return FunctionID{}, false
	}
	return id, true
}

// goReceiverTypeFromReturn derives the receiver type a producer's declared
// return binds: the first non-error component of the (possibly multi-valued)
// return, pointer and type arguments erased, qualified with the producer's own
// package. An alias-qualified return ("cipher.Block") is skipped — expanding
// the alias needs the file's imports, which this pass does not carry; those
// producers are the KB's job.
func goReceiverTypeFromReturn(decl *FunctionDecl) string {
	raw := goFirstValueReturn(decl.ReturnType)
	raw = strings.TrimLeft(raw, "*")
	if i := strings.Index(raw, "["); i > 0 {
		raw = raw[:i]
	}
	if raw == "" || raw == "error" || strings.ContainsAny(raw, " ]") {
		return ""
	}
	// Already qualified: the parser expanded the file's import alias, so the
	// last segment is the type and everything before it the package path.
	if dot := strings.LastIndex(raw, "."); dot > 0 {
		typ := raw[dot+1:]
		if typ == "" || typ[0] < 'A' || typ[0] > 'Z' {
			return ""
		}
		return raw
	}
	if r := raw[0]; r < 'A' || r > 'Z' {
		// predeclared or unexported-shaped: not a receiver identity worth writing
		return ""
	}
	return qualifiedType(decl.ID.Package, raw)
}

// pruneGoPredeclaredCalls drops the calls whose bare name is a predeclared
// identifier and no declaration backs: `len(x)` under the caller's package is
// the universe scope's len, `int(x)` is a conversion, and neither reaches user
// code. A package CAN declare its own `new` or `print` — etcd does both — and
// those calls survive, because their declaration exists; the per-file parser
// cannot know that (the declaration may live in a sibling file), which is why
// the pruning happens here, with the whole package in view.
func pruneGoPredeclaredCalls(graph *CallGraph, ecosystem string) {
	if ecosystem != ecosystemGo {
		return
	}
	pruned := 0
	for _, fn := range graph.Functions {
		kept := fn.Calls[:0]
		for i := range fn.Calls {
			call := &fn.Calls[i]
			// Only a bare call (`len(x)`, raw text equal to its name) can be a
			// builtin; a package with no import path keys it with an empty package.
			if call.Callee.Type == "" && call.Raw == call.Callee.Name && call.ReceiverVar == "" && !call.StaticReceiver &&
				call.FieldReceiver == nil && goPredeclaredIdentifiers[call.Callee.Name] {
				if _, declared := graph.Functions[call.Callee.String()]; !declared {
					pruned++
					continue
				}
			}
			kept = append(kept, fn.Calls[i])
		}
		fn.Calls = kept
	}
	if pruned > 0 {
		log.Debug().Int("pruned", pruned).Msg("Pruned predeclared-identifier calls with no backing declaration")
	}
}

// respellGoPointerReceivers flips the pointer spelling of a typed callee to
// whichever form is actually declared: a value-typed variable calls a
// pointer-receiver method through Go's automatic addressing, so the call was
// keyed (T).m while the declaration lives at (*T).m — the same member, never
// joining. go/types reports the declared receiver's spelling; so do we now,
// for every type the corpus declares. External types stay as written: their
// method sets are unknowable without signatures.
func respellGoPointerReceivers(graph *CallGraph, ecosystem string) {
	if ecosystem != ecosystemGo {
		return
	}
	respelled := 0
	for callerKey, fn := range graph.Functions {
		for i := range fn.Calls {
			call := &fn.Calls[i]
			t := call.Callee.Type
			if t == "" {
				continue
			}
			if _, declared := graph.Functions[call.Callee.String()]; declared {
				continue
			}
			flipped := "*" + t
			if strings.HasPrefix(t, "*") {
				flipped = t[1:]
			}
			candidate := FunctionID{Package: call.Callee.Package, Type: flipped, Name: call.Callee.Name}
			if _, declared := graph.Functions[candidate.String()]; !declared {
				continue
			}
			oldKey := call.Callee.String()
			call.Callee = candidate
			addCaller(graph.Callers, candidate.String(), callerKey, oldKey)
			recordCallEdgeResolution(graph, callerKey, candidate.String(), EdgeKindExact, "", call)
			respelled++
		}
	}
	if respelled > 0 {
		log.Info().Int("respelled", respelled).Msg("Respelled Go pointer receivers to their declared form")
	}
}

// goFirstValueReturn picks the component of a declared return that carries the
// value: the first non-error entry of a multi-value return, or the return
// itself. Named results (`(cfg *Config, err error)`, `(a, b T)`) give their
// types, not their names.
func goFirstValueReturn(returnType string) string {
	raw := strings.TrimSpace(returnType)
	if !strings.HasPrefix(raw, "(") {
		return raw
	}
	inner := strings.TrimSuffix(strings.TrimPrefix(raw, "("), ")")
	for _, p := range goResultTypes(splitTopLevelCommas(inner)) {
		if p != "" && p != "error" {
			return p
		}
	}
	return ""
}

// goResultTypes returns the type of each result of a parenthesized result
// list split at its top-level commas. Go never mixes named and unnamed
// results, so one `name Type` entry makes the whole list named; then a bare
// name takes the type of the next entry that states one (`a, b T`).
func goResultTypes(parts []string) []string {
	named := false
	for _, p := range parts {
		if _, _, ok := goNamedResult(p); ok {
			named = true
			break
		}
	}
	out := make([]string, len(parts))
	if !named {
		for i, p := range parts {
			out[i] = strings.TrimSpace(p)
		}
		return out
	}
	pending := 0
	for i, p := range parts {
		_, typ, ok := goNamedResult(p)
		if !ok {
			continue
		}
		for j := pending; j <= i; j++ {
			out[j] = typ
		}
		pending = i + 1
	}
	return out
}

// goNamedResult splits `name Type` into its name and type; ok is false for a
// bare type or a bare name.
func goNamedResult(part string) (name, typ string, ok bool) {
	part = strings.TrimSpace(part)
	i := strings.IndexAny(part, " \t")
	if i <= 0 {
		return "", "", false
	}
	name, typ = part[:i], strings.TrimSpace(part[i:])
	if typ == "" || goTypeKeywords[name] {
		return "", "", false
	}
	for _, r := range name {
		if r != '_' && !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			return "", "", false
		}
	}
	return name, typ, true
}

// goTypeKeywords start a type literal that has a space in it (`chan T`,
// `func() T`), which is no `name Type` pair.
var goTypeKeywords = map[string]bool{"chan": true, "func": true, "map": true, "struct": true, "interface": true}

// splitTopLevelCommas splits s at the commas outside any brackets, braces or
// parentheses (`func(a, b int)` and `map[K]V` stay whole).
func splitTopLevelCommas(s string) []string {
	var parts []string
	depth, start := 0, 0
	for i, r := range s {
		switch r {
		case '(', '[', '{':
			depth++
		case ')', ']', '}':
			depth--
		case ',':
			if depth == 0 {
				parts = append(parts, s[start:i])
				start = i + 1
			}
		}
	}
	return append(parts, s[start:])
}

// goContractMethod spells a method on a type the way the Go KBs key it:
// `hash.Hash` + `Sum` -> `hash.(Hash).Sum`.
func goContractMethod(qualifiedType, base string) string {
	pkg, typ := splitQualifiedTypeName(qualifiedType)
	if pkg == "" || typ == "" {
		return qualifiedType + "." + base
	}
	return pkg + ".(" + typ + ")." + base
}

// javaVarargsChainContracts retries a Java chain-link contract lookup at
// successively lower arities to absorb varargs call sites: the contract KB
// models a Java varargs parameter as one slot (protocols(String...) is keyed
// at arity 1, varargs: true), so a call passing N literal arguments through
// the varargs slot misses the exact-arity key. A lower-arity match is
// accepted ONLY when the matched contract set is explicitly marked varargs —
// an ordinary lower-arity overload of the same name must NOT absorb a call
// with more arguments (it would inherit a role that does not belong to the
// call site); such matches are skipped and the descent continues, since a
// yet-lower arity may hold the genuine varargs family. The highest matching
// varargs arity below the literal count wins (most fixed parameters matched —
// deterministic). Returns the matched contracts and the contract-declared
// arity, or (nil, callArity) when no varargs contract matches. Java-only:
// Python already has a name-only fallback in ContractsForTolerant and C/C++
// have their own linkage-aware matching, and global Java lookups stay
// exact-arity (Java overload discipline) — this fallback applies only to
// fluent-chain link resolution.
func javaVarargsChainContracts(kb *contracts.KnowledgeBase, method string, callArity int) ([]contracts.Contract, int) {
	for arity := callArity - 1; arity >= 1; arity-- {
		ctrs := kb.ContractsForTolerant(method, arity)
		if len(ctrs) == 0 {
			continue
		}
		if !anyVarargsContract(ctrs) {
			// A positional (non-varargs) overload at this arity cannot be the
			// callee of a call site with more arguments; keep descending.
			continue
		}
		return ctrs, arity
	}
	return nil, callArity
}

// anyVarargsContract reports whether at least one contract in the set is
// explicitly marked varargs (collapsed same-arity overload families share one
// key, so one varargs member marks the whole entry).
func anyVarargsContract(ctrs []contracts.Contract) bool {
	for i := range ctrs {
		if ctrs[i].Varargs {
			return true
		}
	}
	return false
}

// methodBaseArity splits a decorated method name ("withBcrypt#0") into its base
// name and arity. Arity is -1 when the name is not arity-qualified.
func methodBaseArity(name string) (string, int) {
	idx := strings.LastIndex(name, "#")
	if idx < 0 {
		return name, -1
	}
	arity := 0
	for _, ch := range name[idx+1:] {
		if ch < '0' || ch > '9' {
			return name, -1
		}
		arity = arity*10 + int(ch-'0')
	}
	return name[:idx], arity
}

// splitQualifiedTypeName splits a fully-qualified type name into package and
// simple type (e.g. "com.password4j.HashBuilder" -> "com.password4j",
// "HashBuilder").
// splitRustQualifiedTypeName splits a Rust path-qualified type into the module
// path and the type name the parser keys a callee with: the contract KB spells
// a type `schannel::tls_stream::Builder` throughout, and the call-site identity
// is Package "schannel::tls_stream" plus Type "Builder".
func splitRustQualifiedTypeName(fqn string) (pkg, typ string) {
	if idx := strings.LastIndex(fqn, "::"); idx >= 0 {
		return fqn[:idx], fqn[idx+2:]
	}
	return "", fqn
}

func splitQualifiedTypeName(fqn string) (pkg, typ string) {
	if idx := strings.LastIndex(fqn, "."); idx >= 0 {
		return fqn[:idx], fqn[idx+1:]
	}
	return "", fqn
}

// unconditionalContractReturn returns the return type of the first unconditional
// contract in the set, or "" when none applies.
func unconditionalContractReturn(ctrs []contracts.Contract) string {
	for i := range ctrs {
		if ctrs[i].When == nil {
			return ctrs[i].Return.Type
		}
	}
	return ""
}

// dispatchAmbiguousGroupKey groups EdgeResolutions the same way the stitcher's
// dispatchGroupKey does: one interface-dispatch call site (caller + call site +
// method + arity), independent of which of the N candidate targets a given
// EdgeResolution entry names.
type dispatchAmbiguousGroupKey struct {
	Caller     string
	CallSite   int
	StartCol   int
	EndCol     int
	MethodName string
	Arity      int
}

// resolveParameterPassthroughDispatch resolves a narrow, sound special case the
// generic count-of-candidates ambiguity check cannot: a callee function whose
// interface-typed parameter is used, directly and exclusively, as the receiver
// of the ONE ambiguous interface-dispatch call in its body (a "pass-through"
// receiver, e.g. password4j's `with(HashingFunction h) { return h.hash(...); }`).
// That call site is genuinely ambiguous when judged in isolation — `with`'s
// several callers each pass a DIFFERENT concrete HashingFunction implementation
// (withPBKDF2 passes PBKDF2Function, withBcrypt passes BcryptFunction, ...) — so
// stamping a single resolved type on the shared edge would be unsound: correct
// for one caller, wrong for the rest.
//
// Instead, for each caller of the pass-through callee whose argument at the
// parameter's position resolves to ONE concrete type (constructor call, or a
// call whose declared/inferred return type is concrete) that matches EXACTLY
// ONE candidate in the dispatch group, a new direct edge is added from that
// SPECIFIC caller straight to the concrete target — bypassing the shared
// ambiguous node for that caller's reachability only. The original
// caller->passthrough->[ambiguous group] edges are left untouched, so any
// caller this pass cannot resolve keeps failing closed exactly as before.
// passthroughMaxIterations caps the fixpoint loop in resolveParameterPassthroughDispatch.
// Each iteration only adds NEW bypass edges (existing ones are never revisited
// as new sources — addCaller/recordEdgeResolution are idempotent), and a real
// password4j-shaped chain is at most a few hops deep, so this is a generous
// safety valve rather than a realistic limit.
const passthroughMaxIterations = 10

// resolveParameterPassthroughDispatch resolves a narrow, sound special case the
// generic count-of-candidates ambiguity check cannot: a callee function whose
// interface-typed parameter (or, for the SAME-context case, its own implicit
// "this" receiver) is used, directly and exclusively, as the receiver of the
// ONE ambiguous interface-dispatch call in its body (a "pass-through"
// receiver, e.g. password4j's `with(HashingFunction h) { return h.hash(...); }`,
// or an inherited method's `this.hash(...)` self-call). That call site is
// genuinely ambiguous when judged in isolation — `with`'s several callers each
// pass a DIFFERENT concrete HashingFunction implementation (withPBKDF2 passes
// PBKDF2Function, withBcrypt passes BcryptFunction, ...) — so stamping a single
// resolved type on the shared edge would be unsound: correct for one caller,
// wrong for the rest.
//
// Instead, for each caller of the pass-through callee whose argument (or, for
// a "this" receiver, whose own already-resolved bypass context) resolves to
// ONE concrete type that matches EXACTLY ONE candidate in the dispatch group,
// a new direct edge is added from that SPECIFIC caller straight to the
// concrete target — bypassing the shared ambiguous node for that caller's
// reachability only. The original caller->passthrough->[ambiguous group] edges
// are left untouched, so any caller this pass cannot resolve keeps failing
// closed exactly as before.
//
// Runs to a fixpoint (bounded by passthroughMaxIterations) because resolving
// one hop (e.g. withPBKDF2 -> AbstractHashingFunction.hash#3, in a
// PBKDF2Function context) can unlock the NEXT hop inside that same target's
// body (hash#3's own "this.hash(...)" self-call, which the first pass alone
// cannot see since it has no explicit receiver argument to resolve).
func resolveParameterPassthroughDispatch(graph *CallGraph) int {
	// receiverIdx mirrors every ResolvedReceiverType stamped onto
	// graph.EdgeResolutions, keyed by "callerKey\x00calleeKey" so
	// resolvePassthroughForThisReceiver can look up an already-resolved bypass
	// edge in O(1) instead of linearly scanning the (potentially huge, after
	// dispatch fan-out) EdgeResolutions map on every call — see
	// lookupResolvedReceiverType's doc comment for the full contract this
	// index mirrors. Built once and kept in sync by stampResolvedReceiverType
	// for the lifetime of this pass (including across fixpoint iterations,
	// since a later group can depend on an edge a same-iteration earlier group
	// just stamped).
	receiverIdx := newResolvedReceiverIndex(graph)

	// The ambiguous-group membership (groupAmbiguousDispatchEdges) and each
	// group's qualification (passthroughParameterIndex, candidateOwners) are
	// invariant across fixpoint iterations: this pass only ever adds
	// EdgeKindExact bypass edges targeting a CONCRETE candidate — never an
	// EdgeKindInterfaceDispatch edge — so groupAmbiguousDispatchEdges's
	// filtered set never changes. Computing that (and each group's
	// qualification) once instead of on every iteration turns what used to be
	// up to passthroughMaxIterations full rescans of graph.EdgeResolutions
	// (millions of entries on large graphs such as bcprov) into a single
	// rescan.
	//
	// graph.Callers[gk.Caller] is NOT invariant, though: gk.Caller can itself
	// be a bypass TARGET for a different group (a multi-hop chain — e.g.
	// password4j's HashBuilder.withBcrypt() -> BcryptFunction.hash, where
	// BcryptFunction.hash's own inherited AbstractHashingFunction.hash body
	// is a second, deeper ambiguous group). Resolving that outer group adds
	// gk.Caller as a NEW caller of the inner group via addCaller, so the
	// caller list must be re-read from graph.Callers every iteration — see
	// resolveQualifiedPassthroughGroup.
	qualified := qualifyPassthroughGroups(graph)

	totalResolved := 0
	for iter := 0; iter < passthroughMaxIterations; iter++ {
		resolved := 0
		for i := range qualified {
			resolved += resolveQualifiedPassthroughGroup(graph, &qualified[i], receiverIdx)
		}
		totalResolved += resolved
		if resolved == 0 {
			break
		}
	}
	if totalResolved > 0 {
		log.Info().Int("resolved", totalResolved).Msg("Resolved parameter pass-through interface dispatch")
	}
	return totalResolved
}

// qualifiedPassthroughGroup caches one ambiguous dispatch group's
// iteration-invariant qualification (see resolveParameterPassthroughDispatch's
// doc comment): everything passthroughParameterIndex and
// resolveOverloadPerOwner/candidateOwnersByType compute from gk and entries
// alone, plus the group's outer caller list, none of which changes across
// fixpoint iterations.
type qualifiedPassthroughGroup struct {
	gk              dispatchAmbiguousGroupKey
	calleeFn        *FunctionDecl
	paramIdx        int
	candidateOwners map[string]string
}

// qualifyPassthroughGroups computes groupAmbiguousDispatchEdges once and
// resolves each group's iteration-invariant qualification up front, so the
// fixpoint loop in resolveParameterPassthroughDispatch only repeats the part
// that can actually change between iterations: per-caller resolution.
//
// Qualification for one group (gk.Caller is the function whose body issues
// the ambiguous call — the "pass-through candidate"; conservative by design —
// every condition narrows toward "do nothing" on doubt, matching the
// fail-closed default), delegated to passthroughParameterIndex:
//  1. The ambiguous call site must be uniquely identifiable in gk.Caller's
//     body by (line, method, arity) — see findCallAtSite.
//  2. Its receiver is either (a) one of gk.Caller's OWN parameters
//     (positionally matched via FunctionParameter.Name) — a pass-through of an
//     argument — in which case gk.Caller must have EXACTLY ONE call in its
//     body (a parameter could otherwise be reassigned or escape into a branch
//     this pass cannot see); or (b) gk.Caller's own implicit "this" — in which
//     case a multi-call, branching body is tolerated (this's type is fixed for
//     the whole method regardless of branch).
//  3. Each entry in the group names a distinct candidate; each candidate's
//     owner type is derived from its FunctionID.Type (simple name).
func qualifyPassthroughGroups(graph *CallGraph) []qualifiedPassthroughGroup {
	groups := groupAmbiguousDispatchEdges(graph)
	keys := sortedAmbiguousGroupKeys(groups)
	qualified := make([]qualifiedPassthroughGroup, 0, len(keys))
	for _, gk := range keys {
		calleeFn, ambiguousCall, paramIdx, ok := passthroughParameterIndex(graph, gk)
		if !ok {
			continue
		}
		candidateOwners := resolveOverloadPerOwner(graph, &ambiguousCall, candidateOwnersByType(groups[gk]))
		if len(candidateOwners) == 0 {
			continue
		}
		qualified = append(qualified, qualifiedPassthroughGroup{
			gk:              gk,
			calleeFn:        calleeFn,
			paramIdx:        paramIdx,
			candidateOwners: candidateOwners,
		})
	}
	return qualified
}

// resolveQualifiedPassthroughGroup runs one fixpoint iteration's worth of
// per-caller resolution for a pre-qualified group. Returns the number of
// caller-specific bypass edges added this call.
func resolveQualifiedPassthroughGroup(graph *CallGraph, qg *qualifiedPassthroughGroup, receiverIdx resolvedReceiverIndex) int {
	// graph.Callers[gk.Caller] is re-read (and snapshotted before iterating,
	// since resolvePassthroughForCaller mutates graph.Callers via addCaller)
	// on every call rather than cached in qg: unlike the rest of a group's
	// qualification, the caller list is NOT invariant across fixpoint
	// iterations — gk.Caller can itself be resolved as another group's bypass
	// TARGET, which appends a new entry to graph.Callers[gk.Caller] via
	// addCaller (see resolveParameterPassthroughDispatch's doc comment for the
	// password4j multi-hop example this covers). This lookup is O(callers of
	// one function), not a rescan of the whole graph, so it stays cheap.
	callerKeys := append([]string(nil), graph.Callers[qg.gk.Caller]...)
	resolved := 0
	for _, callerKey := range callerKeys {
		outerFn := graph.Functions[callerKey]
		if outerFn == nil {
			continue
		}
		resolved += resolvePassthroughForCaller(graph, outerFn, callerKey, qg.calleeFn, qg.gk, qg.paramIdx, qg.candidateOwners, receiverIdx)
	}
	return resolved
}

// groupAmbiguousDispatchEdges collects every recorded interface_dispatch
// EdgeResolution keyed by call site, mirroring the stitcher's dispatch-group
// identity so a group here has >1 entries exactly when the stitcher would judge
// that call site ambiguous.
func groupAmbiguousDispatchEdges(graph *CallGraph) map[dispatchAmbiguousGroupKey][]edgeResolutionEntry {
	candidateSites, callersByID := passthroughCandidateCallSites(graph)
	if len(candidateSites) == 0 {
		return nil
	}

	edgesByCaller, hubLinksByCaller := interfaceDispatchEdgesAndHubsByCaller(graph)
	compactGroups := make(map[compactDispatchGroupKey][]edgeResolutionEntry)
	for callerKey, candidate := range candidateSites {
		entries := edgesByCaller[callerKey]
		if len(entries) >= 2 {
			for i := range entries {
				entry := entries[i]
				res := entry.resolution
				if !containsDispatchCallSite(candidate.sites, res.CallSite, res.StartCol, res.EndCol, res.MethodName, res.Arity) {
					continue
				}
				gk := compactDispatchGroupKey{CallerID: candidate.id, CallSite: res.CallSite, StartCol: res.StartCol, EndCol: res.EndCol, MethodName: res.MethodName, Arity: res.Arity}
				compactGroups[gk] = append(compactGroups[gk], entry)
			}
		}
		for _, link := range hubLinksByCaller[callerKey] {
			hubEntries := edgesByCaller[link.calleeKey]
			if len(hubEntries) < 2 {
				continue
			}
			method := hubEntries[0].resolution.MethodName
			arity := hubEntries[0].resolution.Arity
			res := link.resolution
			if !containsDispatchCallSite(candidate.sites, res.CallSite, res.StartCol, res.EndCol, method, arity) {
				continue
			}
			gk := compactDispatchGroupKey{CallerID: candidate.id, CallSite: res.CallSite, StartCol: res.StartCol, EndCol: res.EndCol, MethodName: method, Arity: arity}
			compactGroups[gk] = append(compactGroups[gk], hubEntries...)
		}
	}

	groups := make(map[dispatchAmbiguousGroupKey][]edgeResolutionEntry, len(compactGroups))
	for gk, entries := range compactGroups {
		if len(entries) < 2 {
			continue
		}
		groups[dispatchAmbiguousGroupKey{
			Caller:     callersByID[gk.CallerID],
			CallSite:   gk.CallSite,
			StartCol:   gk.StartCol,
			EndCol:     gk.EndCol,
			MethodName: gk.MethodName,
			Arity:      gk.Arity,
		}] = entries
	}
	return groups
}

func interfaceDispatchEdgesAndHubsByCaller(graph *CallGraph) (map[string][]edgeResolutionEntry, map[string][]edgeResolutionEntry) {
	edgesByCaller := make(map[string][]edgeResolutionEntry)
	hubLinksByCaller := make(map[string][]edgeResolutionEntry)
	for key := range graph.EdgeResolutions {
		res := graph.EdgeResolutions[key]
		isDispatch := res.Kind == EdgeKindInterfaceDispatch
		isHubLink := res.Kind == EdgeKindExact && IsSyntheticDispatchHubKey(res.calleeKey)
		if !isDispatch && !isHubLink {
			if res.Kind != EdgeKindExact || res.calleeKey != "" || !IsSyntheticDispatchHubKey(key) {
				continue
			}
		}
		callerKey, calleeKey := res.callerKey, res.calleeKey
		if callerKey == "" || calleeKey == "" {
			var ok bool
			callerKey, calleeKey, ok = splitEdgeResolutionKey(key)
			if !ok {
				continue
			}
		}
		if isDispatch {
			edgesByCaller[callerKey] = append(edgesByCaller[callerKey], edgeResolutionEntry{calleeKey: calleeKey, resolution: res})
		} else if IsSyntheticDispatchHubKey(calleeKey) {
			hubLinksByCaller[callerKey] = append(hubLinksByCaller[callerKey], edgeResolutionEntry{calleeKey: calleeKey, resolution: res})
		}
	}
	return edgesByCaller, hubLinksByCaller
}

type dispatchCallSiteKey struct {
	CallSite   int
	StartCol   int
	EndCol     int
	MethodName string
	Arity      int
}

type compactDispatchGroupKey struct {
	CallerID   int
	CallSite   int
	StartCol   int
	EndCol     int
	MethodName string
	Arity      int
}

type passthroughCandidateCaller struct {
	id    int
	sites []dispatchCallSiteKey
}

func passthroughCandidateCallSites(graph *CallGraph) (map[string]passthroughCandidateCaller, []string) {
	candidates := make(map[string]passthroughCandidateCaller)
	callersByID := make([]string, 0)
	for callerKey, fn := range graph.Functions {
		sites := passthroughCandidateSites(fn)
		if len(sites) == 0 {
			continue
		}
		candidates[callerKey] = passthroughCandidateCaller{id: len(callersByID), sites: sites}
		callersByID = append(callersByID, callerKey)
	}
	return candidates, callersByID
}

func passthroughCandidateSites(fn *FunctionDecl) []dispatchCallSiteKey {
	if fn == nil {
		return nil
	}
	sites := make([]dispatchCallSiteKey, 0, len(fn.Calls))
	for i := range fn.Calls {
		call := &fn.Calls[i]
		if !canPassthroughReceiver(fn, call) {
			continue
		}
		method, arity := methodBaseArity(call.Callee.Name)
		site := dispatchCallSiteKey{CallSite: call.Line, StartCol: call.StartCol, EndCol: call.EndCol, MethodName: method, Arity: arity}
		if !containsDispatchCallSite(sites, site.CallSite, site.StartCol, site.EndCol, site.MethodName, site.Arity) {
			sites = append(sites, site)
		}
	}
	return sites
}

func containsDispatchCallSite(sites []dispatchCallSiteKey, callSite, startCol, endCol int, methodName string, arity int) bool {
	for i := range sites {
		if sites[i].CallSite == callSite && sites[i].StartCol == startCol && sites[i].EndCol == endCol && sites[i].MethodName == methodName && sites[i].Arity == arity {
			return true
		}
	}
	return false
}

func canPassthroughReceiver(fn *FunctionDecl, call *FunctionCall) bool {
	if call.ReceiverVar == "" {
		return true
	}
	if len(fn.Calls) != 1 {
		return false
	}
	for i := range fn.Parameters {
		if fn.Parameters[i].Name != "" && fn.Parameters[i].Name == call.ReceiverVar {
			return true
		}
	}
	return false
}

// edgeResolutionEntry pairs one EdgeResolutions map entry with its parsed
// callee key so grouping code does not re-split the composite key.
type edgeResolutionEntry struct {
	calleeKey  string
	resolution EdgeResolution
}

// splitEdgeResolutionKey recovers the callerKey/calleeKey from an
// EdgeResolutionKey string. EdgeResolutionKeyPrefix builds the key as
// "<callerKey>\x00<calleeKey>\x00<callSite>\x00<declaredType>\x00<method>\x00<arity>";
// callerKey and calleeKey are FunctionID.String() values, which never contain
// \x00, so the first two \x00-delimited fields are exactly callerKey and
// calleeKey. Returns ok=false if the key has fewer than 2 fields (defensive;
// should not happen for well-formed keys produced by EdgeResolutionKey).
func splitEdgeResolutionKey(key string) (callerKey, calleeKey string, ok bool) {
	parts := strings.SplitN(key, "\x00", 3)
	if len(parts) < 3 {
		return "", "", false
	}
	return parts[0], parts[1], true
}

func sortedAmbiguousGroupKeys(groups map[dispatchAmbiguousGroupKey][]edgeResolutionEntry) []dispatchAmbiguousGroupKey {
	keys := make([]dispatchAmbiguousGroupKey, 0, len(groups))
	for k := range groups {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		a, b := keys[i], keys[j]
		if a.Caller != b.Caller {
			return a.Caller < b.Caller
		}
		if a.CallSite != b.CallSite {
			return a.CallSite < b.CallSite
		}
		if a.StartCol != b.StartCol {
			return a.StartCol < b.StartCol
		}
		if a.EndCol != b.EndCol {
			return a.EndCol < b.EndCol
		}
		if a.MethodName != b.MethodName {
			return a.MethodName < b.MethodName
		}
		return a.Arity < b.Arity
	})
	return keys
}

// resolveOverloadPerOwner collapses candidateOwnersByType's owner->[]calleeKey
// map to owner->calleeKey by picking the best-scoring overload for each owner
// with more than one candidate, using the ambiguous call's OWN argument types
// (call is the pass-through function's single internal call, e.g.
// `hashingFunction.hash(plainTextPassword, salt, pepper)` — its argument types
// are fixed regardless of which outer caller reaches it, since they come from
// the pass-through function's own fields/locals, not the outer caller). Reuses
// scoreOverloadCandidate, the same scoring inferJavaArgumentType-based overload
// resolution uses elsewhere in this file. An owner whose best score is 0 (no
// argument matched any parameter), or is shared by two overloads, is dropped
// rather than guessed: the argument types do not tell which one the call
// binds, and the call's dispatch group stays ambiguous. Taking the first in
// candidate order would follow the order the dispatch edges were collected
// in, which changes from run to run.
func resolveOverloadPerOwner(graph *CallGraph, call *FunctionCall, ownerCandidates map[string][]string) map[string]string {
	resolved := make(map[string]string, len(ownerCandidates))
	for owner, keys := range ownerCandidates {
		if len(keys) == 1 {
			resolved[owner] = keys[0]
			continue
		}
		best, bestScore, tied := "", -1, false
		for _, key := range keys {
			fn := graph.Functions[key]
			if fn == nil {
				continue
			}
			switch score := scoreOverloadCandidate(fn, call); {
			case score > bestScore:
				best, bestScore, tied = key, score, false
			case score == bestScore:
				tied = true
			}
		}
		if best != "" && bestScore > 0 && !tied {
			resolved[owner] = best
		}
	}
	return resolved
}

// thisReceiverParamIndex is the sentinel passthroughParameterIndex returns
// when the ambiguous call's receiver is the function's own implicit "this"
// (ReceiverVar == "") rather than a named parameter — e.g.
// AbstractHashingFunction.hash#3's own `hash(peppered, salt)` self-call. In
// that case resolvePassthroughForCaller resolves the concrete type from the
// OUTER caller's own already-resolved bypass context (ResolvedReceiverType on
// the edge that reached gk.Caller) instead of from an argument.
const thisReceiverParamIndex = -1

// passthroughParameterIndex locates the ambiguous call site inside
// gk.Caller's body and classifies its receiver as either a pass-through of one
// of the function's own parameters (returns that parameter's index) or the
// function's own implicit "this" (returns thisReceiverParamIndex). Also
// returns the specific matching FunctionCall (there may be several calls in
// the body; only the one at gk.CallSite/method/arity is relevant). ok=false
// disqualifies the whole group (see resolvePassthroughGroup).
//
// The "this" case tolerates a multi-call, branching body (e.g.
// `if (salt == null) { hash(x) } else { hash(x, salt) }`): this's concrete
// type is fixed for the whole method regardless of which branch runs, so extra
// calls/branches around it do not introduce the ambiguity the parameter case
// guards against. The named-parameter case keeps the stricter "exactly one
// call total" gate: a parameter COULD be reassigned or escape into a branch
// this pass cannot see, so it stays conservative.
func passthroughParameterIndex(graph *CallGraph, gk dispatchAmbiguousGroupKey) (*FunctionDecl, FunctionCall, int, bool) {
	fn := graph.Functions[gk.Caller]
	if fn == nil {
		return nil, FunctionCall{}, 0, false
	}
	call, ok := findCallAtSite(fn, gk)
	if !ok {
		return nil, FunctionCall{}, 0, false
	}
	if call.ReceiverVar == "" {
		return fn, call, thisReceiverParamIndex, true
	}
	if len(fn.Calls) != 1 {
		return nil, FunctionCall{}, 0, false
	}
	for i := range fn.Parameters {
		if fn.Parameters[i].Name != "" && fn.Parameters[i].Name == call.ReceiverVar {
			return fn, call, i, true
		}
	}
	return nil, FunctionCall{}, 0, false
}

// findCallAtSite finds the single call in fn matching gk's call site identity
// (line, method name, arity). Returns ok=false if zero or more than one call
// matches (an unexpected shape this pass should not guess about).
func findCallAtSite(fn *FunctionDecl, gk dispatchAmbiguousGroupKey) (FunctionCall, bool) {
	var found *FunctionCall
	for i := range fn.Calls {
		c := &fn.Calls[i]
		if c.Line != gk.CallSite || (gk.StartCol > 0 && (c.StartCol != gk.StartCol || c.EndCol != gk.EndCol)) {
			continue
		}
		method, arity := methodBaseArity(c.Callee.Name)
		if method != gk.MethodName || arity != gk.Arity {
			continue
		}
		if found != nil {
			return FunctionCall{}, false
		}
		found = c
	}
	if found == nil {
		return FunctionCall{}, false
	}
	return *found, true
}

// candidateOwnersByType maps each candidate's declaring type SIMPLE name
// (FunctionID.Type, e.g. "AbstractHashingFunction") to its callee key(s), for
// candidates with a non-empty owner type. The simple name — not the
// fully-qualified one — is used because resolveArgumentConcreteType's sources
// (FunctionDecl.ReturnType, InferredReturn.Type, and constructor DeclaredType)
// are erased/simple names throughout this codebase (see erasedTypeName), so
// matching on simple name is what actually lines up; a real cross-package name
// collision would require qualifying by package too, which this pass does not
// attempt (out of scope: erased-name provenance does not carry package here).
//
// An owner can map to more than one candidate when the dispatch group's
// method+arity covers multiple overloads declared on the SAME type (e.g.
// AbstractHashingFunction.hash(CharSequence,String,CharSequence) and
// .hash(byte[],byte[],CharSequence) are both arity-3 "hash" methods) — that
// ambiguity is resolved by resolveOverloadPerOwner using the ambiguous call's
// own argument types (the same signal scoreOverloadCandidate uses elsewhere).
func candidateOwnersByType(entries []edgeResolutionEntry) map[string][]string {
	owners := make(map[string][]string, len(entries))
	seen := make(map[string]bool, len(entries))
	for i := range entries {
		calleeKey := entries[i].calleeKey
		id, err := ParseFunctionID(calleeKey)
		if err != nil || id.Type == "" || seen[calleeKey] {
			continue
		}
		seen[calleeKey] = true
		owners[id.Type] = append(owners[id.Type], calleeKey)
	}
	return owners
}

// resolvePassthroughForCaller resolves ONE outer caller's context to a
// concrete receiver type and, if it matches exactly one candidate owner, adds
// a direct bypass edge from callerKey straight to that candidate. Returns 1 if
// an edge was added, else 0.
//
// Two receiver shapes (see passthroughParameterIndex):
//   - paramIdx >= 0: the ambiguous call's receiver is calleeFn's own paramIdx-th
//     parameter. The concrete type comes from resolving outerFn's OWN call to
//     calleeFn at that argument position (a constructor call, or a call whose
//     declared/inferred return type is concrete).
//   - paramIdx == thisReceiverParamIndex: the ambiguous call's receiver is
//     calleeFn's own implicit "this" (calleeFn.ID IS gk.Caller). The concrete
//     type comes from the ResolvedReceiverType this pass already stamped on
//     the edge callerKey->gk.Caller in an earlier iteration — i.e. this
//     extends an existing resolved bypass one hop further into the target's
//     own body, rather than resolving a fresh argument.
func resolvePassthroughForCaller(
	graph *CallGraph,
	outerFn *FunctionDecl,
	callerKey string,
	calleeFn *FunctionDecl,
	gk dispatchAmbiguousGroupKey,
	paramIdx int,
	candidateOwners map[string]string,
	receiverIdx resolvedReceiverIndex,
) int {
	if paramIdx == thisReceiverParamIndex {
		return resolvePassthroughForThisReceiver(graph, callerKey, gk, candidateOwners, receiverIdx)
	}

	call := findCallToCallee(outerFn, calleeFn.ID, len(calleeFn.Parameters))
	if call == nil || paramIdx >= len(call.Arguments) {
		return 0
	}
	argType := resolveArgumentConcreteType(graph, call, paramIdx)
	if argType == "" {
		return 0
	}
	targetKey, ok := resolveCandidateOwner(graph, argType, candidateOwners)
	if !ok {
		return 0
	}
	// Already resolved in a prior iteration: adding the same bypass edge again
	// is a no-op (addCaller dedupes, the resolution map overwrites), but
	// counting it as progress keeps the fixpoint spinning to
	// passthroughMaxIterations instead of terminating.
	if _, _, _, _, exists := lookupResolvedReceiverType(receiverIdx, callerKey, targetKey); exists {
		return 0
	}
	addCaller(graph.Callers, targetKey, callerKey)
	recordEdgeResolution(graph, callerKey, targetKey, EdgeKindExact, "", call.Line, call.StartCol, call.EndCol)
	stampResolvedReceiverType(graph, callerKey, targetKey, call.Line, call.StartCol, call.EndCol, argType, receiverIdx)
	return 1
}

// resolvePassthroughForThisReceiver extends an already-resolved bypass edge
// callerKey->gk.Caller (which carries a ResolvedReceiverType stamped by an
// earlier resolveParameterPassthroughDispatch iteration) one hop further: if
// gk.Caller's own ambiguous "this" call resolves, via that SAME concrete type,
// to exactly one candidate, a new bypass edge callerKey->candidate is added.
// Returns 1 if an edge was added, else 0.
func resolvePassthroughForThisReceiver(
	graph *CallGraph,
	callerKey string,
	gk dispatchAmbiguousGroupKey,
	candidateOwners map[string]string,
	receiverIdx resolvedReceiverIndex,
) int {
	resolvedType, line, startCol, endCol, ok := lookupResolvedReceiverType(receiverIdx, callerKey, gk.Caller)
	if !ok {
		return 0
	}
	targetKey, ok := resolveCandidateOwner(graph, resolvedType, candidateOwners)
	if !ok {
		return 0
	}
	// Same no-progress gate as resolvePassthroughForCaller: a bypass edge
	// stamped in a prior iteration must not count as fixpoint progress.
	if _, _, _, _, exists := lookupResolvedReceiverType(receiverIdx, callerKey, targetKey); exists {
		return 0
	}
	addCaller(graph.Callers, targetKey, callerKey)
	recordEdgeResolution(graph, callerKey, targetKey, EdgeKindExact, "", line, startCol, endCol)
	stampResolvedReceiverType(graph, callerKey, targetKey, line, startCol, endCol, resolvedType, receiverIdx)
	return 1
}

// resolvedReceiverIndex mirrors every ResolvedReceiverType stamped onto
// graph.EdgeResolutions by resolveParameterPassthroughDispatch, keyed by
// "callerKey\x00calleeKey" (the same pairing lookupResolvedReceiverType used
// to search for via a full EdgeResolutions scan). Kept in sync incrementally
// by stampResolvedReceiverType so lookupResolvedReceiverType is O(1) instead
// of O(len(graph.EdgeResolutions)) — on large graphs (e.g. bcprov, with heavy
// interface-dispatch fan-out) EdgeResolutions can hold hundreds of thousands
// of entries, and the old scan ran once per caller per ambiguous group per
// fixpoint iteration.
type resolvedReceiverIndex map[string]resolvedReceiverEntry

// resolvedReceiverEntry is one indexed ResolvedReceiverType plus the
// call-site line it should be attributed to when extended one hop further.
type resolvedReceiverEntry struct {
	resolvedType string
	line         int
	startCol     int
	endCol       int
}

// resolvedReceiverIndexKey builds the lookup key shared by
// lookupResolvedReceiverType and stampResolvedReceiverType's index update.
func resolvedReceiverIndexKey(callerKey, calleeKey string) string {
	return callerKey + "\x00" + calleeKey
}

// newResolvedReceiverIndex seeds a resolvedReceiverIndex from any
// ResolvedReceiverType entries already present in graph.EdgeResolutions.
// In practice resolveParameterPassthroughDispatch is the sole writer of
// ResolvedReceiverType and runs once per build, so this is normally empty at
// call time — seeding defensively keeps the index correct if that ever
// changes.
func newResolvedReceiverIndex(graph *CallGraph) resolvedReceiverIndex {
	idx := make(resolvedReceiverIndex, len(graph.EdgeResolutions))
	for key := range graph.EdgeResolutions {
		res := graph.EdgeResolutions[key]
		if res.ResolvedReceiverType == "" {
			continue
		}
		callerKey, calleeKey, ok := splitEdgeResolutionKey(key)
		if !ok {
			continue
		}
		idx.keepEarliest(resolvedReceiverIndexKey(callerKey, calleeKey), resolvedReceiverEntry{
			resolvedType: res.ResolvedReceiverType,
			line:         res.CallSite,
			startCol:     res.StartCol,
			endCol:       res.EndCol,
		})
	}
	return idx
}

// keepEarliest indexes entry under key unless the key already holds a call
// site that comes first in the source (line, then columns). A caller can
// reach one callee from several sites, each stamped: the edge one hop further
// is attributed to the first of them, not to whichever the iteration of
// graph.EdgeResolutions, a map, reached last.
func (idx resolvedReceiverIndex) keepEarliest(key string, entry resolvedReceiverEntry) {
	if held, ok := idx[key]; ok && cmp.Or(
		cmp.Compare(held.line, entry.line),
		cmp.Compare(held.startCol, entry.startCol),
		cmp.Compare(held.endCol, entry.endCol),
		strings.Compare(held.resolvedType, entry.resolvedType),
	) <= 0 {
		return
	}
	idx[key] = entry
}

// lookupResolvedReceiverType looks up callerKey->calleeKey's ResolvedReceiverType
// (stamped by a previous resolveParameterPassthroughDispatch iteration) in the
// index instead of scanning graph.EdgeResolutions. Returns the resolved type
// and the call-site line to attribute the extended bypass edge to.
func lookupResolvedReceiverType(receiverIdx resolvedReceiverIndex, callerKey, calleeKey string) (resolvedType string, line, startCol, endCol int, ok bool) {
	entry, found := receiverIdx[resolvedReceiverIndexKey(callerKey, calleeKey)]
	if !found {
		return "", 0, 0, 0, false
	}
	return entry.resolvedType, entry.line, entry.startCol, entry.endCol, true
}

// resolveCandidateOwner matches a resolved concrete argument type against the
// dispatch group's candidate owners (keyed by simple type name — see
// candidateOwnersByType), first by exact match, then by walking the concrete
// type's OwnerBases (populated for Java classes from their extends/implements
// clauses) up to inheritanceMaxDepth levels — this is what lets password4j's
// PBKDF2Function (which inherits hash#3 from AbstractHashingFunction without
// overriding it) resolve to the AbstractHashingFunction candidate.
//
// argType may be a simple name (the common case: FunctionDecl.ReturnType /
// InferredReturn.Type are erased/simple names) or occasionally
// fully-qualified (a constructor's DeclaredType); simpleTypeName normalizes
// either shape to its trailing segment before matching/walking.
func resolveCandidateOwner(graph *CallGraph, argType string, candidateOwners map[string]string) (string, bool) {
	simpleName := simpleTypeName(argType)
	if targetKey, ok := candidateOwners[simpleName]; ok {
		return targetKey, true
	}

	seen := map[string]bool{simpleName: true}
	queue := []string{simpleName}
	for depth := 0; depth < inheritanceMaxDepth && len(queue) > 0; depth++ {
		next := queue[0]
		queue = queue[1:]
		decl := findClassDeclByType(graph, next)
		if decl == nil {
			continue
		}
		for _, base := range decl.OwnerBases {
			base = simpleTypeName(strings.TrimSpace(base))
			if base == "" || seen[base] {
				continue
			}
			seen[base] = true
			if targetKey, ok := candidateOwners[base]; ok {
				return targetKey, true
			}
			queue = append(queue, base)
		}
	}
	return "", false
}

// simpleTypeName returns the trailing, unqualified segment of a (possibly
// fully-qualified) type name.
func simpleTypeName(typeName string) string {
	if idx := strings.LastIndex(typeName, "."); idx >= 0 {
		return typeName[idx+1:]
	}
	return typeName
}

// inheritanceMaxDepth caps the OwnerBases ancestor walk in resolveCandidateOwner.
// Java inheritance chains this pass needs to bridge are shallow in practice
// (one or two hops); the cap is a safety valve against a malformed/cyclic
// OwnerBases graph, not a realistic limit.
const inheritanceMaxDepth = 8

// findClassDeclByType finds any FunctionDecl declared on the given
// simple-type-name class, used only to read its OwnerBases (every
// method/constructor of a class carries the same OwnerBases, so the first hit
// is sufficient). Matches by simple name only (see candidateOwnersByType).
func findClassDeclByType(graph *CallGraph, typeName string) *FunctionDecl {
	for _, fn := range graph.Functions {
		if fn.OwnerType == ownerTypeClass && fn.ID.Type == typeName {
			return fn
		}
	}
	return nil
}

// findCallToCallee finds the first call in fn whose resolved callee matches id
// and whose argument count equals wantArity (the pass-through function's own
// parameter count, since the outer call must supply the same arity to reach it).
func findCallToCallee(fn *FunctionDecl, id FunctionID, wantArity int) *FunctionCall {
	for i := range fn.Calls {
		c := &fn.Calls[i]
		if c.Callee.String() == id.String() && len(c.Arguments) == wantArity {
			return c
		}
	}
	return nil
}

// resolveArgumentConcreteType resolves a call argument to a concrete
// (non-interface, non-generic) type using its recorded SourceNodes: a
// constructor call yields its constructed type; a CALL_RESULT yields the
// target function's InferredReturn.Type when set, else its declared
// ReturnType. Returns "" when no concrete type can be determined — the caller
// then leaves the ambiguity exactly as before (fail-closed).
func resolveArgumentConcreteType(graph *CallGraph, call *FunctionCall, argIdx int) string {
	if argIdx >= len(call.ArgumentSources) {
		return ""
	}
	for i := range call.ArgumentSources[argIdx] {
		if typ := concreteTypeFromSourceNode(graph, call.ArgumentSources[argIdx][i]); typ != "" {
			return typ
		}
	}
	return ""
}

func concreteTypeFromSourceNode(graph *CallGraph, src SourceNode) string {
	if src.Type != sourceNodeCallResult || src.CallTarget == nil {
		return ""
	}
	target := src.CallTarget
	if strings.Contains(target.Name, constructorMethodName) {
		if src.DeclaredType != "" {
			return src.DeclaredType
		}
		return qualifiedType(target.Package, target.Type)
	}
	callee := graph.Functions[target.String()]
	if callee == nil {
		return ""
	}
	if callee.InferredReturn != nil && callee.InferredReturn.Origin != OriginJoinFailed && callee.InferredReturn.Type != "" {
		return callee.InferredReturn.Type
	}
	return callee.ReturnType
}

// stampResolvedReceiverType writes ResolvedReceiverType onto the just-recorded
// exact EdgeResolution for callerKey->targetKey at line, so the fragment
// exporter can carry it through as graph-fragment resolved_receiver_type.
func stampResolvedReceiverType(graph *CallGraph, callerKey, targetKey string, line, startCol, endCol int, resolvedType string, receiverIdx resolvedReceiverIndex) {
	// Mirror recordEdgeResolution's method/arity derivation exactly so the key
	// matches the entry it just wrote (EdgeResolutionKey folds MethodName/Arity
	// into the map key, so an approximate key would silently miss).
	method, arity := "", 0
	if calleeID, err := ParseFunctionID(targetKey); err == nil {
		method = BaseFunctionName(calleeID.Name)
		arity = functionArity(calleeID.Name)
	}
	key := EdgeResolutionKey(callerKey, targetKey, EdgeResolution{MethodName: method, Arity: arity, CallSite: line, StartCol: startCol, EndCol: endCol})
	res, ok := graph.EdgeResolutions[key]
	if !ok {
		return
	}
	res.ResolvedReceiverType = resolvedType
	graph.EdgeResolutions[key] = res
	receiverIdx.keepEarliest(resolvedReceiverIndexKey(callerKey, targetKey), resolvedReceiverEntry{resolvedType: resolvedType, line: line, startCol: startCol, endCol: endCol})
}

// buildTypePackageIndex maps simple type names to their packages.
// When a type appears in multiple packages, the first one wins (deterministic via sort).
func buildTypePackageIndex(graph *CallGraph) map[string]string {
	index := make(map[string]string)
	// Sort keys for deterministic output
	keys := make([]string, 0, len(graph.Functions))
	for k := range graph.Functions {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, k := range keys {
		fn := graph.Functions[k]
		if fn.ID.Type == "" {
			continue
		}
		if _, exists := index[fn.ID.Type]; !exists {
			index[fn.ID.Type] = fn.ID.Package
		}
	}
	return index
}

// resolveFluentCallsInFunction processes calls within a single function,
// propagating return types through fluent chains to resolve unresolved calls.
func resolveFluentCallsInFunction(
	fn *FunctionDecl,
	graph *CallGraph,
	typePackages map[string]string,
	methodsByQualifiedArity map[string][]string,
) int {
	resolved := 0
	sortedIndices := sortedFluentCallIndices(fn, graph)

	// Track return type from the last resolved call on each line (fluent chains share a line)
	lastReturnType := ""
	// lastReturnQualifier is the module/package the previous link's return type
	// was DECLARED with, before normalizeLookupTypeName reduced it to a bare
	// name. See resolveFluentCall for why the bare name alone is not enough.
	lastReturnQualifier := ""
	lastLine := -1

	for _, idx := range sortedIndices {
		call := &fn.Calls[idx]
		if call.Line != lastLine {
			lastReturnQualifier = ""
		}
		lastReturnType, lastLine = resetFluentLineState(call, lastReturnType, lastLine)

		if updateFluentReturnTypeFromResolvedCall(call, graph, &lastReturnType, &lastReturnQualifier) {
			continue
		}
		if resolveFluentCall(call, fn, graph, typePackages, methodsByQualifiedArity, &lastReturnType, lastReturnQualifier) {
			resolved++
		}
	}

	return resolved
}

func sortedFluentCallIndices(fn *FunctionDecl, graph *CallGraph) []int {
	sortedIndices := make([]int, len(fn.Calls))
	for i := range sortedIndices {
		sortedIndices[i] = i
	}
	sort.SliceStable(sortedIndices, func(a, b int) bool {
		lineA := fn.Calls[sortedIndices[a]].Line
		lineB := fn.Calls[sortedIndices[b]].Line
		if lineA != lineB {
			return lineA < lineB
		}
		_, aResolved := graph.Functions[fn.Calls[sortedIndices[a]].Callee.String()]
		_, bResolved := graph.Functions[fn.Calls[sortedIndices[b]].Callee.String()]
		if aResolved != bResolved {
			return aResolved
		}
		return false
	})
	return sortedIndices
}

func resetFluentLineState(call *FunctionCall, lastReturnType string, lastLine int) (string, int) {
	if call.Line != lastLine {
		return "", call.Line
	}
	return lastReturnType, lastLine
}

func updateFluentReturnTypeFromResolvedCall(
	call *FunctionCall,
	graph *CallGraph,
	lastReturnType *string,
	lastReturnQualifier *string,
) bool {
	callee, ok := graph.Functions[call.Callee.String()]
	if !ok {
		return false
	}
	if callee.ReturnType != "" {
		*lastReturnType = normalizeLookupTypeName(callee.ReturnType)
		*lastReturnQualifier = declaredTypeQualifier(callee.ReturnType)
	}
	return true
}

// declaredTypeQualifier returns the module/package a declared return type was
// written with, normalized to dots, or "" for an unqualified name:
// "ed25519_dalek::Keypair" -> "ed25519_dalek", "Keypair" -> "".
func declaredTypeQualifier(typeName string) string {
	normalized := strings.TrimSpace(stripGenericSuffix(typeName))
	normalized = strings.TrimLeft(normalized, "*")
	normalized = strings.TrimSpace(strings.TrimSuffix(normalized, "[]"))
	bare := stripQualifiedTypePrefix(normalized)
	if bare == "" || bare == normalized {
		return ""
	}
	qualifier := strings.TrimSuffix(normalized, bare)
	qualifier = strings.TrimRight(qualifier, ":./")
	return strings.ReplaceAll(qualifier, "::", ".")
}

func resolveFluentCall(
	call *FunctionCall,
	fn *FunctionDecl,
	graph *CallGraph,
	typePackages map[string]string,
	methodsByQualifiedArity map[string][]string,
	lastReturnType *string,
	lastReturnQualifier string,
) bool {
	if *lastReturnType == "" || !strings.Contains(call.Raw, ").") {
		return false
	}
	pkg, ok := typePackages[*lastReturnType]
	if !ok {
		return false
	}
	// typePackages maps a BARE type name to a package, and it indexes only types
	// the scanned source declares. When the previous link's return type was
	// declared WITH a module path that is not this package, the propagated type
	// is a dependency's, not this one's, and rewriting the callee to the
	// same-named local method is wrong.
	//
	// Measured on tlfs-crdt 0.1.0 src/crypto.rs:39, `self.to_keypair().sign(msg)`
	// inside the crate's own `impl Keypair`: to_keypair is declared
	// `-> ed25519_dalek::Keypair`, the parser correctly resolved the second link
	// to ed25519_dalek.Keypair.sign, and this pass overwrote it with
	// tlfs_crdt::crypto.Keypair.sign — a same-named method on the wrapper. The
	// call then joins the wrong contract, and any consumer of the call graph that
	// asks which crate the call belongs to gets the wrapper's answer.
	if lastReturnQualifier != "" && !qualifierMatchesPackage(lastReturnQualifier, pkg) {
		return false
	}

	candidateID, candidateFn := findMethodOnTypeOrParents(
		graph, *lastReturnType, pkg, call, typePackages, methodsByQualifiedArity,
	)
	if candidateFn == nil {
		return false
	}

	oldCalleeKey := call.Callee.String()
	call.Callee = candidateID
	addCaller(graph.Callers, candidateID.String(), fn.ID.String(), oldCalleeKey)
	if candidateFn.ReturnType != "" {
		*lastReturnType = normalizeLookupTypeName(candidateFn.ReturnType)
	}
	return true
}

// qualifierMatchesPackage reports whether a declared type's qualifier names the
// same unit as a graph package. A Rust type is written with the path the author
// imported it by, which can be shorter than the declaring module
// ("ed25519_dalek::Keypair" vs package "ed25519_dalek::keypair"), so either side
// containing the other as a leading module segment counts as a match.
func qualifierMatchesPackage(qualifier, pkg string) bool {
	if qualifier == "" || pkg == "" || qualifier == pkg {
		return qualifier == pkg
	}
	return strings.HasPrefix(pkg, qualifier+".") || strings.HasPrefix(qualifier, pkg+".")
}

// findMethodOnTypeOrParents looks for a method on the given type, falling back to
// parent interfaces from the TypeHierarchy if not found directly.
func findMethodOnTypeOrParents(
	graph *CallGraph,
	typeName,
	pkg string,
	call *FunctionCall,
	typePackages map[string]string,
	methodsByQualifiedArity map[string][]string,
) (FunctionID, *FunctionDecl) {
	if candidateID, candidateFn := findBestQualifiedMethodCandidate(
		graph,
		pkg,
		typeName,
		call,
		methodsByQualifiedArity,
	); candidateFn != nil {
		return candidateID, candidateFn
	}

	// Try parent interfaces
	if graph.TypeHierarchy != nil {
		hierarchyKey := qualifiedJavaTypeName(pkg, typeName)
		parents := graph.TypeHierarchy[hierarchyKey]
		if len(parents) == 0 {
			parents = graph.TypeHierarchy[typeName]
		}
		for _, parent := range parents {
			parentPkg := pkg
			parentType := parent
			if pkgName, typeName, ok := splitQualifiedJavaType(parent); ok {
				parentPkg = pkgName
				parentType = typeName
			} else if resolvedPkg, ok := typePackages[parent]; ok {
				parentPkg = resolvedPkg
			}
			if candidateID, candidateFn := findBestQualifiedMethodCandidate(
				graph,
				parentPkg,
				parentType,
				call,
				methodsByQualifiedArity,
			); candidateFn != nil {
				return candidateID, candidateFn
			}
		}
	}

	return FunctionID{}, nil
}

func findBestQualifiedMethodCandidate(
	graph *CallGraph,
	pkg string,
	typeName string,
	call *FunctionCall,
	methodsByQualifiedArity map[string][]string,
) (FunctionID, *FunctionDecl) {
	keys := methodsByQualifiedArity[qualifiedMethodArityKey(pkg, typeName, call.Callee.Name)]
	if len(keys) == 0 {
		return FunctionID{}, nil
	}

	type scoredCandidate struct {
		key   string
		fn    *FunctionDecl
		score int
	}

	scored := make([]scoredCandidate, 0, len(keys))
	for _, key := range keys {
		fn := graph.Functions[key]
		if fn == nil {
			continue
		}
		scored = append(scored, scoredCandidate{
			key:   key,
			fn:    fn,
			score: scoreOverloadCandidate(fn, call),
		})
	}
	if len(scored) == 0 {
		return FunctionID{}, nil
	}

	sort.SliceStable(scored, func(i, j int) bool {
		if scored[i].score == scored[j].score {
			return scored[i].key < scored[j].key
		}
		return scored[i].score > scored[j].score
	})

	return scored[0].fn.ID, scored[0].fn
}

func scoreOverloadCandidate(fn *FunctionDecl, call *FunctionCall) int {
	score := 0
	for i, param := range fn.Parameters {
		inferred := inferJavaArgumentType(call, i)
		if inferred == "" {
			continue
		}

		paramType := normalizeJavaTypeName(param.Type)
		if paramType == inferred {
			score += 4
			continue
		}
		if stripGenericSuffix(paramType) == stripGenericSuffix(inferred) {
			score += 3
			continue
		}
		if strings.HasSuffix(paramType, "[]") && strings.TrimSuffix(paramType, "[]") == inferred {
			score += 2
		}
	}
	return score
}

func inferJavaArgumentType(call *FunctionCall, idx int) string {
	// A cast is the argument's static type, the one javac binds the overload
	// by, whatever the operand's own type: `(Object) null` selects the Object
	// overload among the reference ones a bare null would fit.
	if idx < len(call.Arguments) {
		if cast := javaCastArgumentType(call.Arguments[idx]); cast != "" {
			return cast
		}
	}
	if idx < len(call.ArgumentSources) {
		if inferred := inferTypeFromSourceNodes(call.ArgumentSources[idx]); inferred != "" {
			return inferred
		}
	}
	if idx >= len(call.Arguments) {
		return ""
	}
	return inferJavaArgumentTextType(call.Arguments[idx])
}

// javaCastTypeText matches a cast's parenthesized target as written: a
// possibly qualified name with type arguments and array dimensions.
var javaCastTypeText = regexp.MustCompile(`^[A-Za-z_$][\w$]*(\.[A-Za-z_$][\w$]*)*(<[\w$.,<>?\[\] ]*>)?(\[\])*$`)

// javaCastArgumentType is the target type of an argument written as a cast,
// `(Object) null` or `(byte[]) value`, normalized like a parameter type; ""
// for any other expression. A parenthesized operand followed by a binary
// operator, `(a) - b` or `(a).b()`, is not a cast; a primitive cast may take a
// signed or negated operand.
func javaCastArgumentType(expr string) string {
	expr = strings.TrimSpace(expr)
	if !strings.HasPrefix(expr, "(") {
		return ""
	}
	end := strings.IndexByte(expr, ')')
	if end < 0 {
		return ""
	}
	target := strings.TrimSpace(expr[1:end])
	operand := strings.TrimSpace(expr[end+1:])
	if operand == "" || !javaCastTypeText.MatchString(target) {
		return ""
	}
	switch operand[0] {
	case '+', '-', '~', '!':
		if !isJavaPrimitive(target) {
			return ""
		}
	case '*', '/', '%', '&', '|', '^', '<', '>', '=', '?', ':', '.', ',', '[', ';', ')':
		return ""
	}
	return normalizeJavaTypeName(target)
}

// inferJavaArgumentTextType infers an argument's type from its source text
// alone: literals, `new T(...)` and enum-constant references.
func inferJavaArgumentTextType(expr string) string {
	expr = strings.TrimSpace(expr)
	switch {
	case expr == "":
		return ""
	case strings.HasPrefix(expr, "\"") && strings.HasSuffix(expr, "\""):
		return javaStringType
	case expr == "true" || expr == "false":
		return "boolean"
	case strings.HasPrefix(expr, "new "):
		body := strings.TrimSpace(strings.TrimPrefix(expr, "new "))
		if open := strings.Index(body, "("); open > 0 {
			return normalizeJavaTypeName(body[:open])
		}
	case looksLikeJavaEnumConstant(expr):
		if dot := strings.LastIndex(expr, "."); dot > 0 {
			return normalizeJavaTypeName(expr[:dot])
		}
	case looksLikeIntegerLiteral(expr):
		return "int"
	}

	return ""
}

func inferTypeFromSourceNodes(nodes []SourceNode) string {
	for i := range nodes {
		node := &nodes[i]
		if node.DeclaredType != "" {
			return normalizeJavaTypeName(node.DeclaredType)
		}
		if inferred := inferTypeFromSourceNodes(node.SourceNodes); inferred != "" {
			return inferred
		}
	}
	return ""
}

func looksLikeJavaEnumConstant(expr string) bool {
	if dot := strings.LastIndex(expr, "."); dot > 0 && dot < len(expr)-1 {
		suffix := expr[dot+1:]
		for i, r := range suffix {
			if (r >= 'A' && r <= 'Z') || r == '_' || (i > 0 && r >= '0' && r <= '9') {
				continue
			}
			return false
		}
		return true
	}
	return false
}

func looksLikeIntegerLiteral(expr string) bool {
	expr = strings.TrimSuffix(expr, "L")
	if expr == "" {
		return false
	}
	for i, r := range expr {
		if i == 0 && (r == '+' || r == '-') {
			continue
		}
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// stripGenericSuffix removes generic type parameters from a type name.
// E.g., "Map<String, String>" → "Map", "ClaimsMutator<JwtBuilder>" → "ClaimsMutator".
func stripGenericSuffix(typeName string) string {
	if idx := strings.Index(typeName, "<"); idx > 0 {
		return typeName[:idx]
	}
	return typeName
}

func normalizeLookupTypeName(typeName string) string {
	normalized := strings.TrimSpace(stripGenericSuffix(typeName))
	if normalized == "" {
		return ""
	}

	pointerPrefix := ""
	for strings.HasPrefix(normalized, "*") {
		pointerPrefix += "*"
		normalized = strings.TrimPrefix(normalized, "*")
	}

	arraySuffix := ""
	for strings.HasSuffix(normalized, "[]") {
		arraySuffix = "[]" + arraySuffix
		normalized = strings.TrimSpace(strings.TrimSuffix(normalized, "[]"))
	}

	if stripped := stripQualifiedTypePrefix(normalized); stripped != "" {
		normalized = stripped
	}

	return pointerPrefix + normalized + arraySuffix
}

func stripQualifiedTypePrefix(typeName string) string {
	for _, sep := range []string{"::", "/", "."} {
		if stripped, ok := stripQualifiedTypePrefixBySeparator(typeName, sep); ok {
			return stripped
		}
	}
	return typeName
}

func stripQualifiedTypePrefixBySeparator(typeName, sep string) (string, bool) {
	if !strings.Contains(typeName, sep) {
		return "", false
	}

	parts := strings.Split(typeName, sep)
	for idx, part := range parts {
		if looksLikeQualifiedTypeSegment(part) {
			return strings.Join(parts[idx:], sep), true
		}
	}

	return parts[len(parts)-1], true
}

func looksLikeQualifiedTypeSegment(part string) bool {
	part = strings.TrimLeft(part, "*")
	if part == "" {
		return false
	}

	for _, r := range part {
		return r >= 'A' && r <= 'Z'
	}
	return false
}

func methodLookupName(name string) string {
	return BaseFunctionName(name)
}

// pythonDependencyTopLevelNames is the set of top-level module names the
// versioned packages define, by their directory contents and import path.
func pythonDependencyTopLevelNames(packages []PackageDir) map[string]bool {
	names := map[string]bool{}
	for i := range packages {
		pkg := &packages[i]
		if pkg.Version == "" {
			continue
		}
		if top, _, _ := strings.Cut(pkg.ImportPath, "."); top != "" {
			names[top] = true
		}
		for name := range pythonRootModuleNames(pkg.Dir, "") {
			names[name] = true
		}
	}
	return names
}

// callEdgeKind is how far the graph resolved a call. A Ruby call on a named
// receiver whose type nothing gives -- an instance variable, a parameter --
// is a guess at the method's owner, not a resolution: saying so is what lets
// a consumer report the finding behind it as unknown rather than
// unreachable, which would be a claim the graph cannot make.
func (b *Builder) callEdgeKind(call *FunctionCall) EdgeKind {
	if b.ecosystem != ecosystemRuby {
		return EdgeKindExact
	}
	if call.RubyDispatchCandidate {
		return EdgeKindNameOnly
	}
	if call.Callee.Type != "" || call.ResolvedReceiverType != "" || call.ReceiverVar == "" {
		return EdgeKindExact
	}
	return EdgeKindNameOnly
}
