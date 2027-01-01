// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package schema defines the public interim report contract for SCANOSS crypto-finder.
package schema

import (
	"encoding/json"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/scanoss/reach/paramcondition"
)

// InterimFormatVersion is the current version of the interim report schema.
const InterimFormatVersion = "1.13"

// InterimReport is the standardized output format for all scanners.
// This format provides a unified representation of cryptographic findings
// that can be consumed by the SCANOSS ecosystem and other downstream tools.
type InterimReport struct {
	// Version of the interim report schema (e.g., "1.0")
	Version string `json:"version"`

	// Tool contains information about the scanner that generated this report
	Tool ToolInfo `json:"tool"`

	// Rules describes the ruleset that was used for this scan. Downstream
	// systems can stamp this on persisted results so a rules-pack update is
	// detectable and a finding's provenance is auditable. Empty when no rule
	// source could supply a version (e.g. ad-hoc local files with no manifest).
	Rules RulesInfo `json:"rules,omitempty"`

	// Findings contains all detected cryptographic assets grouped by file
	Findings []Finding `json:"findings"`

	// IncompleteFiles lists, sorted and without repeats, the files whose
	// analysis the scanner cut short at a time or memory limit, so findings
	// in them may be missing. How soon a limit fires depends on how loaded
	// the host is. It is scan state, not part of the public report schema.
	IncompleteFiles []string `json:"-"`
}

// ToolInfo contains metadata about the scanner that produced the report.
type ToolInfo struct {
	// Name of the scanner tool (e.g., "crypto-finder", "cbom-toolkit", etc)
	Name string `json:"name"`

	// Version of the scanner tool (e.g., "1.45.0")
	Version string `json:"version"`
}

// RulesInfo describes the ruleset that fed a scan. The Source field is
// always set when Rules is populated; Name / Version / ChecksumSHA256 are
// best-effort and may be empty depending on the source type.
//
// For remote rulesets, Version is the manifest version returned by the
// SCANOSS API (e.g. "v1.0.0", "latest") and ChecksumSHA256 is the release
// payload hash of a leased ruleset (see the field) or the manifest checksum
// of an unleased one. For local rulesets, Version
// is empty and ChecksumSHA256 is a hash of the loaded rule file contents
// in deterministic order.
type RulesInfo struct {
	// Source is "remote" or "local". Empty when no rules were loaded.
	Source string `json:"source,omitempty"`

	// Name of the ruleset (e.g. "dca"). Remote sources only.
	Name string `json:"name,omitempty"`

	// Version of the ruleset (e.g. "v1.0.0", "latest"). Remote sources only.
	Version string `json:"version,omitempty"`

	// ChecksumSHA256 is the content fingerprint of the ruleset.
	// For remote sources: the release payload's SHA-256 from the lease
	// (payload_sha256) for a leased ruleset, otherwise the checksum the API
	// reported with the download.
	// For local sources: SHA256 of concatenated rule file contents in path-sorted order.
	ChecksumSHA256 string `json:"checksum_sha256,omitempty"`

	// Lease is set when the remote ruleset was a signed (leased) bundle.
	Lease *RulesLease `json:"lease,omitempty"`

	// SkippedCards is how many cards of the ruleset the scan could not read
	// and left out (a card kind newer than the scanner, a malformed card):
	// the rules they carry were not looked for. Zero when none (v1.10+).
	SkippedCards int `json:"skipped_cards,omitempty"`
}

// RulesLease describes the signed lease a remote ruleset was served with. It
// names neither the key nor the tenant the ruleset was issued to.
type RulesLease struct {
	// ExpiresAt is when the lease, and the right to use the ruleset, ends.
	ExpiresAt time.Time `json:"expires_at"`

	// SigningKeyID names the key that signed the lease.
	SigningKeyID string `json:"signing_key_id"`
}

// Finding represents all cryptographic assets discovered in a single file.
// Each file that contains cryptographic material will have one Finding entry.
type Finding struct {
	// FilePath is the path to the file containing cryptographic assets
	FilePath string `json:"file_path"`

	// Language is the programming language of the file (e.g., "java", "python", "go")
	Language string `json:"language"`

	// CryptographicAssets contains all cryptographic materials found in this file
	CryptographicAssets []CryptographicAsset `json:"cryptographic_assets"`
}

// CryptographicAsset represents a single detected cryptographic element.
type CryptographicAsset struct {
	// StartLine is the first line number where the asset was detected. Code
	// assets always carry it; a config asset may omit it (v1.12+).
	StartLine int `json:"start_line,omitempty"`

	// EndLine is the last line number where the asset was detected.
	EndLine int `json:"end_line,omitempty"`

	// Origin says what the asset was read from: code or config (v1.12+). A
	// report older than 1.12 has none, which means code.
	Origin string `json:"origin,omitempty"`

	// ConfigEntry is the configuration entry an asset of origin config was
	// read from (v1.12+).
	ConfigEntry *ConfigEntry `json:"config_entry,omitempty"`

	// StartCol is the 1-based column of the match start (inclusive). 0 = unknown.
	// Populated from the scanner's Start.Col field; non-Java/non-column-aware
	// scanners leave this zero and the system falls back to line-only matching.
	StartCol int `json:"start_col,omitempty"`

	// EndCol is the 1-based column one past the match end (exclusive). 0 = unknown.
	// Uses the same convention as opengrep/semgrep: End.Col = start + len(match).
	EndCol int `json:"end_col,omitempty"`

	// TerminalStartCol/TerminalEndCol retain the structurally selected enclosing
	// call when a scanner focuses a nested argument span. They locate the crypto
	// call for exports and occurrence keys, also when a report published by one
	// scan is read by another (v1.7+).
	TerminalStartCol int `json:"terminal_start_col,omitempty"`
	TerminalEndCol   int `json:"terminal_end_col,omitempty"`

	// ConditionedValuesIncomplete records that the enumeration of the values
	// reaching this asset's selector parameter hit its depth cap or value bound,
	// so a caller value may be missing. The callgraph export reads it to mark
	// the finding's call chains partial. In-process state, not public schema.
	ConditionedValuesIncomplete bool `json:"-"`

	// Served is the reachability verdict a SCANOSS API decided for this
	// dependency asset (the application reachability client). The callgraph export
	// writes it in place of tracing the asset in the local graph, which does
	// not hold the dependency's code. In-process state, not public schema.
	Served *ServedReachability `json:"-"`

	// ConditionedValue is the exact resolved condition (for example
	// "param[0]==SHA-256") a per-value asset was specialized for. Empty on every
	// other asset. It keeps assets that one rule produced at one call distinct in
	// FindingID and OccurrenceKey, also when a report published by one scan is
	// read by another (v1.7+).
	ConditionedValue string `json:"conditioned_value,omitempty"`

	// Match is the actual code snippet that was matched
	Match string `json:"match"`

	// Rules contains information about all detection rules that triggered this finding
	// This allows multiple rules to detect the same cryptographic asset
	Rules []RuleInfo `json:"rules"`

	// Status represents the current state of this finding
	// Values: "pending", "identified", "dismissed", "reviewed"
	Status string `json:"status"`

	// Metadata contains metadata extracted from the cryptographic asset
	// such as key length, algorithm, etc.
	Metadata map[string]string `json:"metadata"`

	// ParameterConditions holds the structured, validated predicates parsed
	// from metadata.crypto.parameterCondition. Nil when the asset carries no
	// predicate; the raw flat string is still retained verbatim in
	// Metadata["parameterCondition"].
	ParameterConditions []paramcondition.Condition `json:"parameter_conditions,omitempty"`

	// OID is the Object Identifier for the cryptographic algorithm.
	// Sources: NIST CSOR, PKCS#1, ANSI X9.62, etc.
	// Example: "2.16.840.1.101.3.4.1.2" for AES-128-CBC
	OID string `json:"oid,omitempty"`

	// FindingID is a stable, short hash identifier for cross-referencing this finding
	// with the callgraph export. Generated as SHA-256(file_path:start_line:rule_id)[:8].
	FindingID string `json:"finding_id,omitempty"`

	// OccurrenceKey is an optional AST-anchored structural identity for this finding.
	// It is omitted when no callgraph anchor is available.
	OccurrenceKey string `json:"occurrence_key,omitempty"`

	// Source indicates how this finding was discovered.
	// Values: "direct" (found in user code), "dependency" (found in a dependency).
	Source string `json:"source,omitempty"`

	// DependencyInfo contains attribution data when the finding originates from a dependency.
	DependencyInfo *DependencyInfo `json:"dependency_info,omitempty"`

	// PURL is the optional package URL promoted from a direct finding's rule metadata.
	PURL string `json:"purl,omitempty"`

	// PQC is the post-quantum classification of an asset that names an
	// algorithm, from the shared PQC dataset (v1.8+).
	PQC *PQCClassification `json:"pqc,omitempty"`

	// Classical is the classical security of an asset that names an
	// algorithm, from the same dataset (v1.11+): whether attacks that need no
	// quantum computer, or the authorities that track them, already rule it
	// out. It is independent of PQC: MD5 is not_applicable to PQC and broken.
	Classical *ClassicalAssessment `json:"classical,omitempty"`
}

// Origins of an asset.
const (
	OriginCode = "code"
	// OriginConfig: read from a configuration file, a certificate or a key.
	OriginConfig = "config"
)

// Origins returns every origin a report may carry, so a consumer can check
// it handles each one.
func Origins() []string { return []string{OriginCode, OriginConfig} }

// ConfigEntry locates an asset inside the file it was read from.
type ConfigEntry struct {
	Format   string   `json:"format"`
	Document int      `json:"document,omitempty"`
	Block    string   `json:"block,omitempty"`
	Path     []string `json:"path"`
	Offset   int64    `json:"offset"`
}

// ServedReachability is a reachability verdict decided by a server for one
// asset, in the callgraph export's vocabulary.
type ServedReachability struct {
	// Reachability is reachable, unreachable or unknown.
	Reachability string
	// Reason says why an unknown verdict is unknown.
	Reason string
	// CallChains are the server's routes to the asset, callgraph export chain
	// frames; Analysis is the export's analysis block. Either may be empty.
	CallChains json.RawMessage
	Analysis   json.RawMessage
}

// PQCClassification is an asset's post-quantum status, with the dates each
// source sets for it.
type PQCClassification struct {
	// Status is vulnerable, safe, hybrid, not_applicable or unassessed; new
	// values may appear.
	Status string `json:"status"`
	// Family is the dataset family the status was read from; empty when unassessed.
	Family string `json:"family,omitempty"`
	// Deadline is the earliest year any source in Deadlines sets. An algorithm
	// NIST disallows already has no NIST year, so it is then another source's:
	// read NIST.Status first.
	Deadline int `json:"deadline,omitempty"`
	// Deadlines holds one cited schedule per source that dates the asset, what
	// is disallowed already first, then the closest year.
	Deadlines []PQCDeadline `json:"deadlines,omitempty"`
	// NIST says how to read NIST's entry in Deadlines (v1.13+). It is set on every
	// vulnerable asset it can date. Nil on one means that its NIST dates, if it
	// has any, are its family's superseded ones: never show them as certain.
	NIST *PQCNISTStatus `json:"nist,omitempty"`
	// DatasetVersion is the PQC dataset version that produced the classification.
	DatasetVersion string `json:"dataset_version"`
}

// PQCNISTStatus is what NIST says today about new use of an asset's own
// algorithm, curve and key size.
type PQCNISTStatus struct {
	// Status is NISTApproved, NISTDeprecated, NISTDisallowed or NISTUndated;
	// new values may appear.
	Status string `json:"status"`
	// Basis is BasisExact or BasisInferred; empty on NISTUndated.
	Basis string `json:"basis,omitempty"`
	// Missing lists, on BasisInferred, the facts the asset does not state
	// (curve, key_bits, dh_group, operation, identity).
	Missing []string `json:"missing,omitempty"`
	// URL links to NIST's page, to show with the entry's citation; empty on
	// NISTUndated.
	URL string `json:"url,omitempty"`
}

// UnmarshalJSON reads an object of another shape as the zero value, which no
// reader may trust: an optional field must not make a whole report unreadable.
func (s *PQCNISTStatus) UnmarshalJSON(data []byte) error {
	type plain PQCNISTStatus
	var p plain
	if json.Unmarshal(data, &p) != nil {
		p = plain{}
	}
	*s = PQCNISTStatus(p)
	return nil
}

// Values of PQCNISTStatus.Status.
const (
	// NISTApproved: approved until the first year of NIST's entry passes.
	NISTApproved = "approved"
	// NISTDeprecated: deprecated already. NIST does not say since when, so the
	// entry has no DeprecatedAfter.
	NISTDeprecated = "deprecated"
	// NISTDisallowed: disallowed already, so the entry has no year at all.
	NISTDisallowed = "disallowed"
	// NISTUndated: the algorithm or curve is known and NIST gives it no date
	// (X25519, secp256k1), so Deadlines has no NIST entry.
	NISTUndated = "undated"
)

// Values of PQCNISTStatus.Basis.
const (
	// BasisExact: the asset's own curve or key size decides the dates.
	BasisExact = "exact"
	// BasisInferred: the asset does not state the facts in Missing, so these
	// are the earliest dates that could apply.
	BasisInferred = "inferred"
)

// PQCDeadline is one source's schedule for an asset. Each year is the last one
// before the change: DisallowedAfter 2027 is disallowed from January 1, 2028. A
// year the source does not set is zero, also when the change is in force
// already; PQCClassification.NIST tells the two apart.
type PQCDeadline struct {
	Source          string `json:"source"`
	DeprecatedAfter int    `json:"deprecated_after,omitempty"`
	DisallowedAfter int    `json:"disallowed_after,omitempty"`
	MigrateBy       int    `json:"migrate_by,omitempty"`
	Citation        string `json:"citation"`
}

// ClassicalAssessment is an asset's classical security, with the sources its
// status rests on.
type ClassicalAssessment struct {
	// Status is broken, deprecated, acceptable or unassessed; new values may
	// appear.
	Status string `json:"status"`
	// Family is the dataset family whose rule decided the status: the most
	// severe algorithm the asset names. Empty when no family is known.
	Family string `json:"family,omitempty"`
	// DecidedBy names what decided the status: the family, or what is no family
	// (a protocol version "TLS 1.0", a suite property "null-cipher").
	DecidedBy string `json:"decided_by,omitempty"`
	// Reason says why, in English.
	Reason string `json:"reason,omitempty"`
	// Citations are the sources a broken or deprecated status rests on, never
	// empty for those statuses.
	Citations []ClassicalCitation `json:"citations,omitempty"`
	// Missing lists the facts an algorithm in the asset needed and the asset
	// did not carry (key_bits, curve, identity). On an unassessed asset it
	// says why; beside a deprecated one it says the status is a lower bound.
	Missing []string `json:"missing,omitempty"`
	// DatasetVersion is the dataset version that produced the assessment.
	DatasetVersion string `json:"dataset_version"`
}

// ClassicalCitation is one source a classical status rests on.
type ClassicalCitation struct {
	// Document names the source, such as an RFC or a NIST publication.
	Document string `json:"document"`
	// Section is the part of the document that says so; empty when the whole
	// document is cited.
	Section string `json:"section,omitempty"`
	// URL links to the document.
	URL string `json:"url,omitempty"`
}

// DependencyInfo contains attribution metadata for findings originating from dependencies.
type DependencyInfo struct {
	// Module is the dependency module path (e.g., "golang.org/x/crypto").
	Module string `json:"module"`
	// Version is the dependency version (e.g., "v0.17.0").
	Version string `json:"version"`
	// PURL is the canonical package URL when the dependency ecosystem is known.
	PURL string `json:"purl,omitempty"`
	// Markers and Extras, for a Python dependency, are the PEP 508
	// environment markers under which the project's lock installs it and the
	// extras it enables, as written. Absent when it is installed
	// unconditionally, and for every other ecosystem.
	Markers []string `json:"markers,omitempty"`
	Extras  []string `json:"extras,omitempty"`
}

// RuleInfo contains information about the detection rule that identified the cryptographic asset.
type RuleInfo struct {
	// ID is the unique identifier for the rule
	// Example: "<language>.crypto.<library>.<operation>-<specifics>"
	ID string `json:"id"`

	// Message is a human-readable description of what was detected
	Message string `json:"message"`

	// Severity indicates the importance level of the finding
	// Values: "WARNING", "ERROR", "INFO"
	Severity string `json:"severity"`

	// Version is the ruleset version when known (e.g., "latest", "v1.0.1")
	Version string `json:"version,omitempty"`
}

// GetKey generates a unique key for deduplication based on asset type and identifying metadata.
// Assets with the same key are considered the same cryptographic entity and will be merged.
// The key is constructed using asset-type-specific identifying fields:
//   - algorithm: algorithmName if available, otherwise algorithmFamily + mode + padding, otherwise algorithmFamily
//   - related-crypto-material: materialType
//   - protocol: protocolType
//   - certificate: certificateSerialNumber (or location-based fallback when missing)
//
// This method provides a single source of truth for asset identity across the codebase,
// used by both the deduplicator (per-file) and aggregator (cross-file).
func (c *CryptographicAsset) GetKey() string {
	assetType := c.Metadata["assetType"]

	switch assetType {
	case "algorithm":
		return c.getAlgorithmKey()
	case "related-crypto-material":
		return c.getRelatedCryptoMaterialKey()
	case "protocol":
		return c.getProtocolKey()
	case "certificate":
		return c.getCertificateKey()
	default:
		return fmt.Sprintf("%d:%d:%s", c.StartLine, c.EndLine, assetType)
	}
}

// getAlgorithmKey generates a key for algorithm assets using algorithmName or using algorithmFamily with mode and padding if available.
// Additional metadata fields are appended as sorted key=value pairs for enhanced uniqueness.
// Format: "algorithm:<name>:<metadata>" or "algorithm:<family>:<mode>:<padding>:<metadata>" or "algorithm:<family>:<metadata>".
// If primary identifiers are missing, fall back to a location-based key to avoid merging unrelated assets.
func (c *CryptographicAsset) getAlgorithmKey() string {
	family := c.Metadata["algorithmFamily"]
	name := c.Metadata["algorithmName"]
	mode := c.Metadata["algorithmMode"]
	padding := c.Metadata["algorithmPadding"]

	// Exclude fields already used in the primary key
	excludeKeys := []string{"algorithmFamily", "algorithmName", "algorithmMode", "algorithmPadding"}
	metadataSuffix := c.getMetadataKeySuffix(excludeKeys)

	if name != "" {
		return fmt.Sprintf("algorithm:%s%s", name, metadataSuffix)
	}

	if mode != "" && padding != "" {
		return fmt.Sprintf("algorithm:%s:%s:%s%s", family, mode, padding, metadataSuffix)
	}
	if mode != "" {
		return fmt.Sprintf("algorithm:%s:%s%s", family, mode, metadataSuffix)
	}

	// If family is empty, fall back to location-based key to prevent merging distinct assets
	if family == "" {
		location := fmt.Sprintf("%d:%d", c.StartLine, c.EndLine)
		return fmt.Sprintf("algorithm:location:%s%s", location, metadataSuffix)
	}

	return fmt.Sprintf("algorithm:%s%s", family, metadataSuffix)
}

// getRelatedCryptoMaterialKey generates a key for related-crypto-material assets using materialType.
// Additional metadata fields are appended as sorted key=value pairs for enhanced uniqueness.
// Format: "related-crypto-material:<type>:<metadata>".
// If materialType is missing, fall back to a location-based key to avoid merging unrelated assets.
func (c *CryptographicAsset) getRelatedCryptoMaterialKey() string {
	materialType := c.Metadata["materialType"]

	// Exclude fields already used in the primary key
	excludeKeys := []string{"materialType"}
	metadataSuffix := c.getMetadataKeySuffix(excludeKeys)

	// If materialType is empty, fall back to location-based key to prevent merging distinct assets
	if materialType == "" {
		location := fmt.Sprintf("%d:%d", c.StartLine, c.EndLine)
		return fmt.Sprintf("related-crypto-material:location:%s%s", location, metadataSuffix)
	}

	return fmt.Sprintf("related-crypto-material:%s%s", materialType, metadataSuffix)
}

// getProtocolKey generates a key for protocol assets using protocolType and optional version.
// Additional metadata fields are appended as sorted key=value pairs for enhanced uniqueness.
// Format: "protocol:<type>:<version>:<metadata>" or "protocol:<type>:<metadata>".
// If protocolType is missing, fall back to a location-based key to avoid merging unrelated assets.
func (c *CryptographicAsset) getProtocolKey() string {
	protocolType := strings.ToLower(strings.TrimSpace(c.Metadata["protocolType"]))
	protocolVersion := strings.TrimSpace(c.Metadata["protocolVersion"])

	// Exclude fields already used in the primary key
	excludeKeys := []string{"protocolType", "protocolVersion"}
	metadataSuffix := c.getMetadataKeySuffix(excludeKeys)

	// If protocolType is empty, fall back to location-based key to prevent merging distinct assets
	if protocolType == "" {
		location := fmt.Sprintf("%d:%d", c.StartLine, c.EndLine)
		return fmt.Sprintf("protocol:location:%s%s", location, metadataSuffix)
	}

	if protocolVersion != "" {
		return fmt.Sprintf("protocol:%s:%s%s", protocolType, protocolVersion, metadataSuffix)
	}

	return fmt.Sprintf("protocol:%s%s", protocolType, metadataSuffix)
}

// getCertificateKey generates a key for certificate assets using certificateSerialNumber.
// Additional metadata fields are appended as sorted key=value pairs for enhanced uniqueness.
// Format: "certificate:<serialNumber>:<metadata>".
// If serial number is missing, fall back to a location-based key to avoid merging
// distinct certificate-related findings in the same file.
func (c *CryptographicAsset) getCertificateKey() string {
	serialNumber := strings.TrimSpace(c.Metadata["certificateSerialNumber"])
	certType := strings.TrimSpace(c.Metadata["certificateType"])
	certFormat := strings.TrimSpace(c.Metadata["certificateFormat"])

	// Exclude fields already used in the primary key
	excludeKeys := []string{"certificateSerialNumber", "certificateType", "certificateFormat"}
	metadataSuffix := c.getMetadataKeySuffix(excludeKeys)

	if serialNumber != "" {
		return fmt.Sprintf("certificate:%s%s", serialNumber, metadataSuffix)
	}

	if certType != "" || certFormat != "" {
		return fmt.Sprintf("certificate:%d:%d:%s:%s%s", c.StartLine, c.EndLine, certType, certFormat, metadataSuffix)
	}

	return fmt.Sprintf("certificate:%d:%d%s", c.StartLine, c.EndLine, metadataSuffix)
}

// getMetadataKeySuffix generates sorted key=value pairs from metadata fields.
// This enhances asset keys with additional identifying metadata beyond the primary identifier.
// Excludes: assetType, filePath, startLine, endLine (always excluded)
// Additional exclusions can be provided via excludeKeys parameter (e.g., algorithmName, protocolType).
// Returns a string of colon-separated key=value pairs in alphabetical order.
// Example: ":api=Cipher.getInstance:library=JCA:primitive=ae".
func (c *CryptographicAsset) getMetadataKeySuffix(excludeKeys []string) string {
	// Always exclude these fields from the suffix
	alwaysExclude := map[string]bool{
		"assetType": true,
		"filePath":  true,
		"startLine": true,
		"endLine":   true,
	}

	// Add custom exclude keys
	for _, key := range excludeKeys {
		alwaysExclude[key] = true
	}

	// Collect remaining metadata keys
	var keys []string
	for key, value := range c.Metadata {
		if !alwaysExclude[key] && value != "" {
			keys = append(keys, key)
		}
	}

	// Sort keys alphabetically for consistent ordering
	sort.Strings(keys)

	// Build the key=value suffix
	var suffix strings.Builder
	for _, key := range keys {
		suffix.WriteString(":")
		suffix.WriteString(key)
		suffix.WriteString("=")
		suffix.WriteString(c.Metadata[key])
	}

	return suffix.String()
}

// UnmarshalJSON provides backward compatibility for the old "rule" field format.
// It handles both:
//   - Old format: {"rule": {...}}  -> converted to {"rules": [{...}]}
//   - New format: {"rules": [{...}, {...}]}.
func (c *CryptographicAsset) UnmarshalJSON(data []byte) error {
	// Create a temporary type to avoid recursion
	type Alias CryptographicAsset

	// Try to unmarshal with the new format first
	aux := &struct {
		Rule *RuleInfo `json:"rule,omitempty"`
		*Alias
	}{
		Alias: (*Alias)(c),
	}

	if err := json.Unmarshal(data, &aux); err != nil {
		return err
	}

	// If old "rule" field is present and Rules array is empty, migrate it
	if aux.Rule != nil && len(c.Rules) == 0 {
		c.Rules = []RuleInfo{*aux.Rule}
	}

	return nil
}

// SortFindings sorts the Findings array by FilePath (lexicographically).
// This ensures deterministic output regardless of scan order.
func (r *InterimReport) SortFindings() {
	sort.Slice(r.Findings, func(i, j int) bool {
		return r.Findings[i].FilePath < r.Findings[j].FilePath
	})
}

// SortAssets sorts CryptographicAssets within each Finding by StartLine.
// This ensures assets within the same file appear in line order.
func (r *InterimReport) SortAssets() {
	for i := range r.Findings {
		sort.Slice(r.Findings[i].CryptographicAssets, func(a, b int) bool {
			return r.Findings[i].CryptographicAssets[a].StartLine < r.Findings[i].CryptographicAssets[b].StartLine
		})
	}
}
