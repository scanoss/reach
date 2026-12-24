// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package entrypoints loads the framework entry-point catalog: which
// functions a web framework, task queue, CLI library or container calls, so
// that no call edge in the application leads to them. The catalog is data,
// one YAML file per framework under <language>/<framework>.yaml. Each entry
// names the package that brings the framework into scope, the names it
// declares, and the shape the callgraph parsers recognize (a decorator, a
// handler registration call, ...). The parsers own the shapes and the
// language semantics that belong to no library (main, a __main__ guard, Go
// init functions); this package owns only the names.
package entrypoints

import (
	"bytes"
	"embed"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"go.yaml.in/yaml/v3"
)

//go:embed */*.yaml
var catalogFS embed.FS

// SchemaVersion is the only schema_version a catalog file may declare.
const SchemaVersion = "1"

// Shape is how source code hands a function to a framework. A parser
// recognizes each shape in its own language.
type Shape string

const (
	// ShapeDecorator is a Java annotation or a Python or TypeScript decorator
	// on the function: @GetMapping, @app.route("/x"), @Post(). A Java
	// constructor is a function here too (@Inject, @Autowired). In Rust it is
	// an attribute on the function (#[get("/")]) or on the impl block whose
	// methods the framework calls (#[tonic::async_trait]). In C# it is an
	// attribute on the method ([HttpGet]) or on the controller type whose
	// actions the framework calls ([ApiController]).
	ShapeDecorator Shape = "decorator"
	// ShapeRegistrationCall is a call that passes the function to the
	// framework: app.get("/x", handler), http.HandleFunc("/x", h),
	// path("x/", views.index). In Rust it may be a method of a value that
	// comes from the framework's crate: web::get().to(handler).
	ShapeRegistrationCall Shape = "registration_call"
	// ShapeHandlerField is a struct literal of a framework type whose field
	// holds the function: &cobra.Command{RunE: run}.
	ShapeHandlerField Shape = "handler_field"
	// ShapeSupertype is a method of a type that extends, implements or embeds
	// a framework type: HttpServlet.doPost, a Django View's get, the methods
	// of a type embedding a generated gRPC Unimplemented...Server.
	ShapeSupertype Shape = "supertype"
	// ShapeServerRegistration is a call that registers a service
	// implementation with a generated Register<Service>Server function, as
	// pb.RegisterKeysServer(grpcServer, impl). Names are patterns with "*".
	// The parser roots the methods of the registered value that belong to the
	// service.
	ShapeServerRegistration Shape = "server_registration"
	// ShapeInterfaceMethod is a method that implements a framework interface
	// by signature: ServeHTTP(http.ResponseWriter, *http.Request).
	ShapeInterfaceMethod Shape = "interface_method"
	// ShapeFileConvention is an export the framework finds by the file's
	// location: the POST of a Next.js app/**/route.ts.
	ShapeFileConvention Shape = "file_convention"
	// ShapeManagedType is an annotation on a class that a container
	// instantiates itself, so no application code calls its constructor: a
	// Java @Component, @ApplicationScoped or @Stateless bean. The parser roots
	// the code that runs when the container creates an instance: the class's
	// constructors and its initializer code (field initializers, initializer
	// blocks). Its methods are not matched; a decorator entry names those.
	ShapeManagedType Shape = "managed_type"
)

// Root kinds an entry may give, as the callgraph spells them.
const (
	RootKindFrameworkEntry = "framework_entry"
	RootKindMain           = "main"
)

// Path rules of a registration call.
const (
	// PathRequired asks for a path (or method) argument before the handler,
	// so a call such as cache.get(fn) is not a route.
	PathRequired = "required"
	// PathOptional accepts a registration without a path: app.use(fn).
	PathOptional = "optional"
	// ReceiverAny is the only value of receiver: see Entry.AnyReceiver.
	ReceiverAny = "any"
)

// AnyName in names matches every method a supertype entry's type declares
// (every exported one, in Go). AnyPackage in from matches a type from any
// imported package, for generated code such as gRPC servers.
const (
	AnyName    = "*"
	AnyPackage = "*"
)

// shapesByLanguage lists the shapes each language's parser recognizes. A
// catalog entry in any other shape would be silently ignored, so the loader
// rejects it.
var shapesByLanguage = map[string][]Shape{
	"java":   {ShapeDecorator, ShapeRegistrationCall, ShapeSupertype, ShapeManagedType},
	"node":   {ShapeDecorator, ShapeRegistrationCall, ShapeSupertype, ShapeFileConvention},
	"python": {ShapeDecorator, ShapeRegistrationCall, ShapeSupertype, ShapeFileConvention},
	"go":     {ShapeRegistrationCall, ShapeHandlerField, ShapeSupertype, ShapeInterfaceMethod, ShapeServerRegistration},
	"rust":   {ShapeDecorator, ShapeRegistrationCall},
	"csharp": {ShapeDecorator, ShapeRegistrationCall, ShapeSupertype},
}

// packageSeparator is how each language spells a subpackage, for matching
// from: "flask" covers "flask.views", "github.com/go-chi/chi" covers
// "github.com/go-chi/chi/v5", "actix_web" covers "actix_web::web",
// "Microsoft.AspNetCore" covers "Microsoft.AspNetCore.Mvc".
var packageSeparator = map[string]string{"java": ".", "python": ".", "node": "/", "go": "/", "rust": "::", "csharp": "."}

// Entry is one catalog entry.
type Entry struct {
	// Language and Framework name the catalog file the entry comes from; File
	// is its path in the catalog.
	Language, Framework, File string
	Shape                     Shape
	// From lists the packages or modules that bring the framework into
	// scope: a Java package, a Python module, an npm package, a Go import
	// path. A subpackage matches too. For a file convention it is the
	// dependency the nearest manifest must declare.
	From []string
	// Names are the decorator, method, field or export names the shape
	// matches.
	Names []string
	// Types restricts a supertype, handler field or registration to these
	// type names of From ("HttpServlet", "Command"); a pattern may hold one
	// "*". Empty means any type of From (supertype only).
	Types []string
	// Path is PathRequired or PathOptional (registration_call only).
	Path string
	// ParameterTypes are the parameter types an interface method has, each
	// a type of From, as "ResponseWriter" or "*Request" (interface_method
	// only).
	ParameterTypes []string
	// Directory is a path segment the file must be under, and Files the file
	// names without extension it may have (file_convention only; either may
	// be empty). A Python supertype entry may also set Directory.
	Directory string
	Files     []string
	// Anchored puts Directory, or the files when there is none, at the root of
	// the application or under its src/, instead of anywhere in the path
	// (node file_convention only).
	Anchored bool
	// AnyReceiver lets a registration call match by name alone when its
	// receiver has no known origin, as a router passed in as a parameter:
	// def setup_routes(app): app.router.add_get("/", index). Only names no
	// other framework uses should set it (registration_call only, written
	// receiver: any).
	AnyReceiver bool
	// Hook marks a function the framework calls back while the code runs, as
	// a validator, a template filter or an event listener. It is an entry
	// point, but libraries declare such callbacks too, so it does not show
	// that its module runs as a program: a module whose only entries are
	// hooks keeps every uncalled function a root.
	Hook bool
	// RootKind is the root kind a matched function gets.
	RootKind string
	// ID names the entry across the catalog, as
	// <language>/<framework>:<shape>[:<directory>]:<first name>
	// ("java/spring:decorator:RequestMapping"). The loader rejects two entries
	// with one ID, so an export can say which entry made a function an entry
	// point.
	ID string
}

// DependencyEntry is code of a dependency that the framework's runtime calls
// itself once the application has started the framework: a servlet filter an
// auto-configuration registers, the embedded server a boot application
// starts, the handler a static route installs. It is written in a catalog
// file's dependency_entries, apart from entries: the parsers never read it.
// The stitch roots it (graphfrag.ActivatedEntry) when the application reaches
// one of WhenCalled and every component of WhenPresent is in the closure.
type DependencyEntry struct {
	// Language and Framework name the catalog file the entry comes from; File
	// is its path in the catalog.
	Language, Framework, File string
	// Functions are the graph keys of the dependency functions the framework
	// calls; "*" matches any run of characters.
	Functions []string
	// WhenCalled are the graph keys of which the application must reach one,
	// as the call that starts the framework; "*" as in Functions.
	WhenCalled []string
	// WhenPresent are versionless purls the closure must all hold.
	WhenPresent []string
}

// HasName reports whether the entry names name, or every name. The names of a
// server registration are patterns ("Register*Server"), and so may be those
// of a supertype ("resolve_*", "clean_*").
func (e *Entry) HasName(name string) bool {
	if slices.Contains(e.Names, name) || slices.Contains(e.Names, AnyName) {
		return true
	}
	if !namePatternShape(e.Shape) {
		return false
	}
	for _, pattern := range e.Names {
		if ok, err := path.Match(pattern, name); err == nil && ok {
			return true
		}
	}
	return false
}

// Covers reports whether pkg is one of From or a subpackage of one.
func (e *Entry) Covers(pkg string) bool {
	if pkg == "" {
		return false
	}
	sep := packageSeparator[e.Language]
	for _, from := range e.From {
		if from == AnyPackage || pkg == from || strings.HasPrefix(pkg, from+sep) {
			return true
		}
	}
	return false
}

// HasType reports whether typeName is one of Types, or Types is empty.
func (e *Entry) HasType(typeName string) bool {
	if len(e.Types) == 0 {
		return true
	}
	for _, pattern := range e.Types {
		if ok, err := path.Match(pattern, typeName); err == nil && ok {
			return true
		}
	}
	return false
}

// Catalog is the loaded, validated entry-point catalog.
type Catalog struct {
	entries    map[string]map[Shape][]Entry
	byID       map[string]*Entry
	dependency []DependencyEntry
}

// DependencyEntries returns every file's dependency entries, in file order.
func (c *Catalog) DependencyEntries() []DependencyEntry {
	if c == nil {
		return nil
	}
	return c.dependency
}

// Entry returns the entry with the given ID.
func (c *Catalog) Entry(id string) (Entry, bool) {
	if c == nil || c.byID[id] == nil {
		return Entry{}, false
	}
	return *c.byID[id], true
}

// Entries returns the language's entries of one shape.
func (c *Catalog) Entries(language string, shape Shape) []Entry {
	if c == nil {
		return nil
	}
	return c.entries[language][shape]
}

// Named reports whether any entry of the shape names name. Parsers use it to
// skip the binding work for a call or decorator no framework declares.
func (c *Catalog) Named(language string, shape Shape, name string) bool {
	entries := c.Entries(language, shape)
	for i := range entries {
		if entries[i].HasName(name) {
			return true
		}
	}
	return false
}

// Match returns the first entry of the shape that covers pkg and names name
// (and typeName, when the entry lists types).
func (c *Catalog) Match(language string, shape Shape, pkg, typeName, name string) (Entry, bool) {
	entries := c.Entries(language, shape)
	for i := range entries {
		e := &entries[i]
		if e.HasName(name) && e.Covers(pkg) && e.HasType(typeName) {
			return *e, true
		}
	}
	return Entry{}, false
}

// InDirectory reports whether filePath lies under a directory named Directory,
// or Directory is empty. filePath should be relative to the scanned tree, so
// a directory above the scan root never counts.
func (e *Entry) InDirectory(filePath string) bool {
	if e.Directory == "" {
		return true
	}
	return strings.Contains("/"+filepath.ToSlash(filePath)+"/", "/"+e.Directory+"/")
}

// MatchAnyReceiver returns the first entry of the shape that names name and
// matches a call whose receiver has no known origin (AnyReceiver).
func (c *Catalog) MatchAnyReceiver(language string, shape Shape, name string) (Entry, bool) {
	entries := c.Entries(language, shape)
	for i := range entries {
		e := &entries[i]
		if e.AnyReceiver && e.HasName(name) {
			return *e, true
		}
	}
	return Entry{}, false
}

// MatchInFile is Match for an entry that may be restricted to a directory: it
// also requires filePath to lie under the entry's Directory.
func (c *Catalog) MatchInFile(language string, shape Shape, pkg, typeName, name, filePath string) (Entry, bool) {
	entries := c.Entries(language, shape)
	for i := range entries {
		e := &entries[i]
		if e.HasName(name) && e.Covers(pkg) && e.HasType(typeName) && e.InDirectory(filePath) {
			return *e, true
		}
	}
	return Entry{}, false
}

// yamlFile is a catalog file as written.
type yamlFile struct {
	SchemaVersion string        `yaml:"schema_version"`
	Language      string        `yaml:"language"`
	Framework     yamlFramework `yaml:"framework"`
	Entries       []yamlEntry   `yaml:"entries"`
	// DependencyEntries are the file's DependencyEntry list.
	DependencyEntries []yamlDependencyEntry `yaml:"dependency_entries"`
}

type yamlDependencyEntry struct {
	Functions   []string `yaml:"functions"`
	WhenCalled  []string `yaml:"when_called"`
	WhenPresent []string `yaml:"when_present"`
}

// validateDependencyEntry checks one dependency entry: it names functions and
// the calls that activate them (an entry nothing activates would make the
// dependency's code live in every application), and its purls are versionless.
func validateDependencyEntry(raw *yamlDependencyEntry) (DependencyEntry, error) {
	switch {
	case len(raw.Functions) == 0:
		return DependencyEntry{}, errors.New("functions must not be empty")
	case len(raw.WhenCalled) == 0:
		return DependencyEntry{}, errors.New("when_called must not be empty")
	}
	for _, list := range [][]string{raw.Functions, raw.WhenCalled, raw.WhenPresent} {
		for _, value := range list {
			if strings.TrimSpace(value) == "" || strings.Trim(value, "*") == "" {
				return DependencyEntry{}, errors.New("a list holds an empty value or a bare \"*\"")
			}
		}
	}
	for _, purl := range raw.WhenPresent {
		if !strings.HasPrefix(purl, "pkg:") || strings.Contains(purl, "@") {
			return DependencyEntry{}, fmt.Errorf("when_present %q must be a versionless purl", purl)
		}
	}
	return DependencyEntry{Functions: raw.Functions, WhenCalled: raw.WhenCalled, WhenPresent: raw.WhenPresent}, nil
}

type yamlFramework struct {
	Name        string `yaml:"name"`
	Description string `yaml:"description"`
}

type yamlEntry struct {
	Shape          Shape    `yaml:"shape"`
	From           []string `yaml:"from"`
	Names          []string `yaml:"names"`
	Types          []string `yaml:"types"`
	Path           string   `yaml:"path"`
	ParameterTypes []string `yaml:"parameter_types"`
	Directory      string   `yaml:"directory"`
	Files          []string `yaml:"files"`
	Anchored       bool     `yaml:"anchored"`
	Receiver       string   `yaml:"receiver"`
	Hook           bool     `yaml:"hook"`
	RootKind       string   `yaml:"root_kind"`
}

// LoadEmbedded loads the catalog built into the binary.
func LoadEmbedded() (*Catalog, error) {
	return LoadFS(catalogFS)
}

// LoadFS loads every <language>/<framework>.yaml of fsys. A file must be
// valid on its own, its language must match its directory, and no two files
// may declare the same framework or claim the same name: every entry has one
// owner.
func LoadFS(fsys fs.FS) (*Catalog, error) {
	paths, err := fs.Glob(fsys, "*/*.yaml")
	if err != nil {
		return nil, fmt.Errorf("entrypoints: %w", err)
	}
	sort.Strings(paths)
	catalog := &Catalog{entries: make(map[string]map[Shape][]Entry)}
	frameworks := make(map[string]string) // language/framework -> file
	claims := make(map[string]string)     // claim key -> file
	for _, file := range paths {
		data, readErr := fs.ReadFile(fsys, file)
		if readErr != nil {
			return nil, fmt.Errorf("entrypoints: read %s: %w", file, readErr)
		}
		entries, dependency, loadErr := load(file, data)
		if loadErr != nil {
			return nil, loadErr
		}
		catalog.dependency = append(catalog.dependency, dependency...)
		if dir := path.Dir(file); len(entries) > 0 && entries[0].Language != dir {
			return nil, fmt.Errorf("entrypoints: %s: language %q does not match its directory %q", file, entries[0].Language, dir)
		}
		if dir := path.Dir(file); len(dependency) > 0 && dependency[0].Language != dir {
			return nil, fmt.Errorf("entrypoints: %s: language %q does not match its directory %q", file, dependency[0].Language, dir)
		}
		if len(entries) > 0 {
			id := entries[0].Language + "/" + entries[0].Framework
			if other, dup := frameworks[id]; dup {
				return nil, fmt.Errorf("entrypoints: framework %q is declared by both %s and %s", id, other, file)
			}
			frameworks[id] = file
		}
		for i := range entries {
			if claimErr := claim(claims, &entries[i]); claimErr != nil {
				return nil, claimErr
			}
			catalog.add(entries[i])
		}
	}
	return catalog, nil
}

func (c *Catalog) add(e Entry) {
	if c.entries[e.Language] == nil {
		c.entries[e.Language] = make(map[Shape][]Entry)
	}
	c.entries[e.Language][e.Shape] = append(c.entries[e.Language][e.Shape], e)
	if c.byID == nil {
		c.byID = make(map[string]*Entry)
	}
	c.byID[e.ID] = &e
}

// claim records the entry's ID and every (shape, package, type, name) it
// matches, and fails when another entry, in this file or another, already
// claims one.
func claim(claims map[string]string, e *Entry) error {
	if other, dup := claims["id|"+e.ID]; dup {
		return fmt.Errorf("entrypoints: %s and %s both declare entry %q", other, e.File, e.ID)
	}
	claims["id|"+e.ID] = e.File
	types := e.Types
	if len(types) == 0 {
		types = []string{""}
	}
	scope := e.Directory + "/" + strings.Join(e.Files, ",")
	for _, from := range e.From {
		for _, typeName := range types {
			for _, name := range e.Names {
				key := strings.Join([]string{e.Language, string(e.Shape), from, typeName, scope, name}, "|")
				if other, dup := claims[key]; dup {
					return fmt.Errorf("entrypoints: %s and %s both claim %s %s %q from %q", other, e.File, e.Language, e.Shape, name, from)
				}
				claims[key] = e.File
			}
		}
	}
	return nil
}

// Load parses and validates one catalog file. file names it in errors and in
// the entries.
func Load(file string, data []byte) ([]Entry, error) {
	entries, _, err := load(file, data)
	return entries, err
}

// load is Load that also returns the file's dependency entries.
func load(file string, data []byte) ([]Entry, []DependencyEntry, error) {
	var raw yamlFile
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(&raw); err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, fmt.Errorf("entrypoints: %s: %w", file, err)
	}
	if err := validateHeader(&raw); err != nil {
		return nil, nil, fmt.Errorf("entrypoints: %s: %w", file, err)
	}
	entries := make([]Entry, 0, len(raw.Entries))
	for i := range raw.Entries {
		entry, err := validateEntry(raw.Language, &raw.Entries[i])
		if err != nil {
			return nil, nil, fmt.Errorf("entrypoints: %s: entries[%d]: %w", file, i, err)
		}
		entry.Framework = raw.Framework.Name
		entry.File = file
		entry.ID = entryID(&entry)
		entries = append(entries, entry)
	}
	dependency := make([]DependencyEntry, 0, len(raw.DependencyEntries))
	for i := range raw.DependencyEntries {
		entry, err := validateDependencyEntry(&raw.DependencyEntries[i])
		if err != nil {
			return nil, nil, fmt.Errorf("entrypoints: %s: dependency_entries[%d]: %w", file, i, err)
		}
		entry.Language, entry.Framework, entry.File = raw.Language, raw.Framework.Name, file
		dependency = append(dependency, entry)
	}
	return entries, dependency, nil
}

func entryID(e *Entry) string {
	parts := []string{e.Language + "/" + e.Framework, string(e.Shape)}
	if e.Directory != "" {
		parts = append(parts, e.Directory)
	}
	return strings.Join(append(parts, e.Names[0]), ":")
}

func validateHeader(raw *yamlFile) error {
	switch {
	case raw.SchemaVersion != SchemaVersion:
		return fmt.Errorf("schema_version must be %q, got %q", SchemaVersion, raw.SchemaVersion)
	case shapesByLanguage[raw.Language] == nil:
		return fmt.Errorf("unsupported language %q", raw.Language)
	case raw.Framework.Name == "":
		return errors.New("framework.name is required")
	case len(raw.Entries) == 0 && len(raw.DependencyEntries) == 0:
		return errors.New("entries and dependency_entries must not both be empty")
	}
	return nil
}

func validateEntry(language string, raw *yamlEntry) (Entry, error) {
	if !slices.Contains(shapesByLanguage[language], raw.Shape) {
		return Entry{}, fmt.Errorf("shape %q is not recognized for %s", raw.Shape, language)
	}
	if err := validateLists(raw); err != nil {
		return Entry{}, err
	}
	if raw.RootKind != RootKindFrameworkEntry && raw.RootKind != RootKindMain {
		return Entry{}, fmt.Errorf("root_kind must be %q or %q, got %q", RootKindFrameworkEntry, RootKindMain, raw.RootKind)
	}
	if raw.Hook && raw.RootKind != RootKindFrameworkEntry {
		return Entry{}, fmt.Errorf("a hook must have root_kind %q", RootKindFrameworkEntry)
	}
	if err := validateShapeFields(raw); err != nil {
		return Entry{}, err
	}
	if raw.Shape == ShapeSupertype && raw.Directory != "" && language != "python" {
		return Entry{}, fmt.Errorf("field directory is not read by a %s supertype entry", language)
	}
	entry := Entry{
		Language: language, Shape: raw.Shape, From: raw.From, Names: raw.Names, Types: raw.Types,
		Path: raw.Path, ParameterTypes: raw.ParameterTypes, Directory: raw.Directory, Files: raw.Files, Anchored: raw.Anchored,
		AnyReceiver: raw.Receiver == ReceiverAny, Hook: raw.Hook, RootKind: raw.RootKind,
	}
	if entry.Shape == ShapeRegistrationCall && entry.Path == "" {
		entry.Path = PathRequired
	}
	return entry, nil
}

func validateLists(raw *yamlEntry) error {
	if len(raw.From) == 0 {
		return errors.New("from must name at least one package")
	}
	if len(raw.Names) == 0 {
		return errors.New("names must not be empty")
	}
	for _, list := range [][]string{raw.From, raw.Names, raw.Types, raw.ParameterTypes, raw.Files} {
		for _, value := range list {
			if strings.TrimSpace(value) == "" {
				return errors.New("a list holds an empty value")
			}
		}
	}
	if raw.Shape != ShapeSupertype && raw.Shape != ShapeServerRegistration && (slices.Contains(raw.From, AnyPackage) || slices.Contains(raw.Names, AnyName)) {
		return fmt.Errorf("%q in from or names is only valid for shape %q", AnyName, ShapeSupertype)
	}
	if err := validateNamePatterns(raw); err != nil {
		return err
	}
	for _, pattern := range raw.Types {
		if _, err := path.Match(pattern, ""); err != nil {
			return fmt.Errorf("types pattern %q: %w", pattern, err)
		}
	}
	return nil
}

// namePatternShape reports whether a shape reads its names as patterns.
func namePatternShape(shape Shape) bool {
	return shape == ShapeServerRegistration || shape == ShapeSupertype
}

// validateNamePatterns keeps patterns in the names of a server registration
// or a supertype only, and a pattern must keep a prefix: no other shape
// matches a name as a pattern.
func validateNamePatterns(raw *yamlEntry) error {
	for _, name := range raw.Names {
		pattern := name != AnyName && strings.ContainsAny(name, "*?[")
		switch {
		case raw.Shape == ShapeServerRegistration && name == AnyName:
			return fmt.Errorf("names of shape %q must be patterns that keep a prefix, not %q", ShapeServerRegistration, AnyName)
		case pattern && raw.Shape == ShapeFileConvention && strings.Count(name, "*") == 1 && strings.HasSuffix(name, ".*"):
			// Every function of an exported object: actions.*.
		case pattern && !namePatternShape(raw.Shape):
			return fmt.Errorf("name %q is a pattern, which only shapes %q and %q read", name, ShapeServerRegistration, ShapeSupertype)
		case pattern && strings.IndexAny(name, "*?[") == 0:
			return fmt.Errorf("name pattern %q must keep a prefix", name)
		case pattern:
			if _, err := path.Match(name, ""); err != nil {
				return fmt.Errorf("names pattern %q: %w", name, err)
			}
		}
	}
	return nil
}

// validateShapeFields rejects a field the entry's shape does not read, so a
// typo cannot pass as data that silently does nothing.
func validateShapeFields(raw *yamlEntry) error {
	unused := func(field string, set bool, readers ...Shape) error {
		if set && !slices.Contains(readers, raw.Shape) {
			return fmt.Errorf("field %s is not read by shape %q", field, raw.Shape)
		}
		return nil
	}
	return errors.Join(
		unused("path", raw.Path != "", ShapeRegistrationCall),
		unused("parameter_types", len(raw.ParameterTypes) > 0, ShapeInterfaceMethod),
		unused("directory", raw.Directory != "", ShapeFileConvention, ShapeSupertype),
		unused("files", len(raw.Files) > 0, ShapeFileConvention),
		unused("anchored", raw.Anchored, ShapeFileConvention),
		unused("types", len(raw.Types) > 0, ShapeSupertype, ShapeHandlerField),
		unused("receiver", raw.Receiver != "", ShapeRegistrationCall),
		validateShapeRequirements(raw),
	)
}

// validateShapeRequirements checks the fields a shape cannot do without.
func validateShapeRequirements(raw *yamlEntry) error {
	var errs []error
	switch {
	case raw.Receiver != "" && raw.Receiver != ReceiverAny:
		errs = append(errs, fmt.Errorf("receiver must be %q, got %q", ReceiverAny, raw.Receiver))
	case raw.Path != "" && raw.Path != PathRequired && raw.Path != PathOptional:
		errs = append(errs, fmt.Errorf("path must be %q or %q, got %q", PathRequired, PathOptional, raw.Path))
	case raw.Shape == ShapeHandlerField && len(raw.Types) == 0:
		errs = append(errs, errors.New("a handler_field entry must list types"))
	case raw.Shape == ShapeInterfaceMethod && len(raw.ParameterTypes) == 0:
		errs = append(errs, errors.New("an interface_method entry must list parameter_types"))
	case raw.Shape == ShapeFileConvention && raw.Directory == "" && len(raw.Files) == 0:
		errs = append(errs, errors.New("a file_convention entry must set directory or files"))
	}
	return errors.Join(errs...)
}
