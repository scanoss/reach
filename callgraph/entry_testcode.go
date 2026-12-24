// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"path/filepath"
	"strings"
)

// testAnnotations mark Java test and test-fixture methods (JUnit 4 and 5,
// TestNG). A test runner calls them, but they are not the application.
var testAnnotations = map[string]bool{
	"Test": true, "ParameterizedTest": true, "RepeatedTest": true, "TestFactory": true,
	"TestTemplate": true, "BeforeEach": true, "AfterEach": true, "BeforeAll": true,
	"AfterAll": true, "Before": true, "After": true, "BeforeClass": true, "AfterClass": true,
	"BeforeMethod": true, "AfterMethod": true, "BeforeSuite": true, "AfterSuite": true,
	"BeforeTest": true, "AfterTest": true, "DataProvider": true,
}

// isTestDeclaration reports whether decl is test code: a test annotation, or
// a file in a test source location. A test is never an entry point, so a test
// method nothing calls is a no_callers root only in a module without an entry
// point (entry_scope.go), and a test doing crypto inline stays unreachable. Test sources are only in the graph under --include-tests.
func isTestDeclaration(decl *FunctionDecl) bool {
	for _, annotation := range decl.Annotations {
		if testAnnotations[annotation] && !decl.javaForeignTests {
			return true
		}
	}
	return nativeFuzzEntries[decl.ID.Name] || isTestSourcePath(decl.FilePath)
}

// isTestSourcePath follows the built-in test exclusions (skip.
// DefaultSkippedTestPatterns) plus the Node and Python test file names.
func isTestSourcePath(path string) bool {
	if path == "" {
		return false
	}
	slashed := "/" + filepath.ToSlash(path)
	for _, dir := range []string{"/test/", "/tests/", "/__tests__/"} {
		if strings.Contains(slashed, dir) {
			return true
		}
	}
	base := strings.ToLower(filepath.Base(slashed))
	switch {
	case strings.HasSuffix(base, "test.java"), strings.HasSuffix(base, "tests.java"),
		strings.HasSuffix(base, "_test.go"), strings.HasSuffix(base, "_test.py"),
		strings.HasPrefix(base, "test_") && strings.HasSuffix(base, ".py"), base == "conftest.py",
		strings.Contains(base, ".test."), strings.Contains(base, ".spec."):
		return true
	}
	return false
}
