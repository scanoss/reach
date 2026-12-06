// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package callgraph

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"sync"
)

// nodePathConfig is what a tsconfig.json or jsconfig.json says about bare
// specifiers that name project files: compilerOptions.baseUrl and
// compilerOptions.paths, both resolved to absolute directories.
type nodePathConfig struct {
	// baseURL is the directory bare specifiers resolve against, when the
	// config sets baseUrl.
	baseURL string
	// pathsBase is the directory paths targets are relative to: baseUrl when
	// set, else the directory of the config that declares paths.
	pathsBase string
	paths     map[string][]string
}

// nodePathConfigs caches the config that governs each directory (nil: none).
var nodePathConfigs sync.Map // dir -> *nodePathConfig

// resolveNodeAliasSpecifier rewrites a bare specifier that a tsconfig or
// jsconfig alias maps to a project file ("@/components/x", "~/models/y") as
// the relative specifier from filePath's directory that names the same file,
// so the relative resolver handles it. It reports false when no alias of the
// nearest config covers the specifier or the file it names does not exist: a
// package import stays a package import.
func resolveNodeAliasSpecifier(filePath, specifier string) (string, bool) {
	if specifier == "" || isNodeRelativeSpecifier(specifier) || strings.HasPrefix(specifier, "/") || strings.HasPrefix(specifier, "node:") ||
		strings.Contains(filepath.ToSlash(filePath), "/node_modules/") {
		return "", false
	}
	dir := filepath.Dir(filePath)
	config := nodePathConfigFor(dir)
	if config == nil {
		return "", false
	}
	for _, target := range config.targets(specifier) {
		if !nodeSourceFileExists(target) && !nodeSourceFileExists(filepath.Join(target, "index")) && !nodeFileExists(target) {
			continue
		}
		rel, err := filepath.Rel(dir, target)
		if err != nil {
			continue
		}
		rel = filepath.ToSlash(rel)
		if !strings.HasPrefix(rel, "../") && rel != ".." {
			rel = "./" + rel
		}
		return rel, true
	}
	return "", false
}

// targets lists the files a specifier may name, in the order TypeScript tries
// them: the longest-prefix paths pattern's substitutions, then baseUrl.
func (c *nodePathConfig) targets(specifier string) []string {
	var out []string
	best, bestPrefix := "", -1
	for pattern := range c.paths {
		prefix, suffix, wildcard := strings.Cut(pattern, "*")
		matched := pattern == specifier
		if wildcard {
			matched = len(specifier) >= len(prefix)+len(suffix) && strings.HasPrefix(specifier, prefix) && strings.HasSuffix(specifier, suffix)
		}
		if matched && len(prefix) > bestPrefix {
			best, bestPrefix = pattern, len(prefix)
		}
	}
	if bestPrefix >= 0 {
		prefix, suffix, wildcard := strings.Cut(best, "*")
		star := ""
		if wildcard {
			star = specifier[len(prefix) : len(specifier)-len(suffix)]
		}
		for _, substitution := range c.paths[best] {
			out = append(out, filepath.Join(c.pathsBase, filepath.FromSlash(strings.Replace(substitution, "*", star, 1))))
		}
	}
	if c.baseURL != "" {
		out = append(out, filepath.Join(c.baseURL, filepath.FromSlash(specifier)))
	}
	return out
}

// nodePathConfigFor returns what the nearest tsconfig.json or jsconfig.json
// at or above dir says, nil when it sets neither baseUrl nor paths: the
// nearest config wins, as in the TypeScript compiler. The walk stops at a
// node_modules directory.
func nodePathConfigFor(dir string) *nodePathConfig {
	if cached, ok := nodePathConfigs.Load(dir); ok {
		return cached.(*nodePathConfig)
	}
	var config *nodePathConfig
	for _, name := range []string{"tsconfig.json", "jsconfig.json"} {
		file := filepath.Join(dir, name)
		if nodeFileExists(file) {
			config = readNodePathConfig(file, 0)
			break
		}
	}
	if config == nil {
		if parent := filepath.Dir(dir); parent != dir && filepath.Base(dir) != "node_modules" {
			config = nodePathConfigFor(parent)
		}
	}
	nodePathConfigs.Store(dir, config)
	return config
}

// readNodePathConfig reads baseUrl and paths from a config file, following a
// relative extends for what the file does not set itself.
func readNodePathConfig(file string, depth int) *nodePathConfig {
	data, err := os.ReadFile(file)
	if err != nil || depth > 4 {
		return nil
	}
	var raw struct {
		Extends         json.RawMessage `json:"extends"`
		CompilerOptions struct {
			BaseURL *string             `json:"baseUrl"`
			Paths   map[string][]string `json:"paths"`
		} `json:"compilerOptions"`
	}
	if json.Unmarshal(stripJSONC(data), &raw) != nil {
		return nil
	}
	dir := filepath.Dir(file)
	var inherited *nodePathConfig
	var extends string
	if json.Unmarshal(raw.Extends, &extends) == nil && (strings.HasPrefix(extends, "./") || strings.HasPrefix(extends, "../")) {
		parent := filepath.Join(dir, filepath.FromSlash(extends))
		if !strings.HasSuffix(parent, ".json") && !nodeFileExists(parent) {
			parent += ".json"
		}
		inherited = readNodePathConfig(parent, depth+1)
	}
	config := &nodePathConfig{}
	if inherited != nil {
		*config = *inherited
	}
	if raw.CompilerOptions.BaseURL != nil {
		config.baseURL = filepath.Join(dir, filepath.FromSlash(*raw.CompilerOptions.BaseURL))
	}
	if raw.CompilerOptions.Paths != nil {
		config.paths = raw.CompilerOptions.Paths
		config.pathsBase = dir
	}
	if config.baseURL != "" {
		config.pathsBase = config.baseURL
	}
	if config.baseURL == "" && config.paths == nil {
		return nil
	}
	return config
}

// stripJSONC removes the comments and trailing commas a tsconfig may hold, so
// encoding/json reads it.
func stripJSONC(data []byte) []byte {
	out := make([]byte, 0, len(data))
	inString, escaped := false, false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			out = append(out, c)
			switch {
			case escaped:
				escaped = false
			case c == '\\':
				escaped = true
			case c == '"':
				inString = false
			}
			continue
		}
		switch {
		case c == '"':
			inString = true
			out = append(out, c)
		case c == '/' && i+1 < len(data) && data[i+1] == '/':
			for i < len(data) && data[i] != '\n' {
				i++
			}
			if i < len(data) {
				out = append(out, '\n')
			}
		case c == '/' && i+1 < len(data) && data[i+1] == '*':
			i += 2
			for i+1 < len(data) && (data[i] != '*' || data[i+1] != '/') {
				i++
			}
			i++
		case c == ',':
			j := i + 1
			for j < len(data) && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r') {
				j++
			}
			if j < len(data) && (data[j] == '}' || data[j] == ']') {
				continue
			}
			out = append(out, c)
		default:
			out = append(out, c)
		}
	}
	return out
}

// nodeFileExists reports whether path is a regular file.
func nodeFileExists(path string) bool {
	info, err := os.Stat(path)
	return err == nil && !info.IsDir()
}
