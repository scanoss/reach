// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package fragbuild

import (
	"bufio"
	"encoding/json"
	"encoding/xml"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"golang.org/x/mod/modfile"
)

type pomRootModule struct {
	XMLName    xml.Name      `xml:"project"`
	GroupID    string        `xml:"groupId"`
	ArtifactID string        `xml:"artifactId"`
	Parent     pomRootParent `xml:"parent"`
}

type pomRootParent struct {
	GroupID string `xml:"groupId"`
}

// DetectRootModule returns the module name a manifest at targetDir declares
// for the scan root: the go.mod module path, the Cargo [package] name as the
// crate identifier, the Maven groupId:artifactId or Gradle rootProject.name,
// or the package.json name.
//
// It is empty when no manifest names the module (or for Python, C, C++, Ruby,
// C#). The directory name is never used as a fallback so two scans of the same
// tree from differently named temporary directories emit identical symbol keys.
func DetectRootModule(targetDir, ecosystem string) string {
	switch ecosystem {
	case EcosystemGo:
		return detectGoRootModule(targetDir)
	case EcosystemJava:
		return detectJavaRootModule(targetDir)
	case EcosystemRust:
		return strings.ReplaceAll(detectSectionName(filepath.Join(targetDir, "Cargo.toml"), "[package]"), "-", "_")
	case EcosystemPython:
		return ""
	case EcosystemNode:
		return detectPackageJSONName(targetDir)
	}
	return ""
}

func detectGoRootModule(targetDir string) string {
	data, err := os.ReadFile(filepath.Join(targetDir, "go.mod")) // #nosec G304 -- the scan target's own go.mod.
	if err != nil {
		return ""
	}
	return modfile.ModulePath(data)
}

func detectJavaRootModule(targetDir string) string {
	if pomName := detectPomRootModule(targetDir); pomName != "" {
		return pomName
	}
	return detectGradleRootModule(targetDir)
}

func detectPomRootModule(targetDir string) string {
	data, err := os.ReadFile(filepath.Join(targetDir, "pom.xml")) // #nosec G304 -- the scan target's own pom.xml.
	if err != nil {
		return ""
	}
	var pom pomRootModule
	if err := xml.Unmarshal(data, &pom); err != nil {
		return ""
	}
	groupID := pom.GroupID
	if groupID == "" {
		groupID = pom.Parent.GroupID
	}
	if groupID == "" || pom.ArtifactID == "" {
		return pom.ArtifactID
	}
	return groupID + ":" + pom.ArtifactID
}

var gradleRootNamePattern = regexp.MustCompile(`(?m)^\s*rootProject\.name\s*=\s*["']([^"']+)["']`)

func detectGradleRootModule(targetDir string) string {
	for _, candidate := range []string{"settings.gradle", "settings.gradle.kts"} {
		data, err := os.ReadFile(filepath.Join(targetDir, candidate)) // #nosec G304 -- the scan target's own Gradle settings.
		if err != nil {
			continue
		}
		matches := gradleRootNamePattern.FindStringSubmatch(string(data))
		if len(matches) == 2 {
			return strings.TrimSpace(matches[1])
		}
	}
	return ""
}

func detectPackageJSONName(targetDir string) string {
	data, err := os.ReadFile(filepath.Join(targetDir, "package.json")) // #nosec G304 -- the scan target's own package.json.
	if err != nil {
		return ""
	}
	var manifest struct {
		Name string `json:"name"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		return ""
	}
	return strings.TrimSpace(manifest.Name)
}

func detectSectionName(path string, sections ...string) string {
	file, err := os.Open(path) // #nosec G304 -- the scan target's own manifest.
	if err != nil {
		return ""
	}
	defer func() { _ = file.Close() }()

	allowed := make(map[string]bool, len(sections))
	for _, section := range sections {
		allowed[section] = true
	}

	inSection := false
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if allowed[line] {
			inSection = true
			continue
		}
		if strings.HasPrefix(line, "[") {
			inSection = false
			continue
		}
		if !inSection || !strings.HasPrefix(line, "name") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		return strings.Trim(strings.TrimSpace(parts[1]), "\"'")
	}
	return ""
}
