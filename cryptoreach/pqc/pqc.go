// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package pqc classifies served findings for post-quantum risk and assesses
// their classical security with the shared PQC dataset, so a dataset release reaches mined findings without re-mining.
// The application reachability response (cryptoreach) serves its blocks; the
// SCANOSS API and the offline client therefore classify alike.
package pqc

import (
	"slices"
	"strconv"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
	"github.com/scanoss/reach/purl"
)

// Classification is one finding's post-quantum block, as crypto-finder writes
// it into the scan report and the API serves it. schema.PQCClassification
// documents the fields; ToSchema and FromSchema convert between the two.
type Classification struct {
	Status         string                `json:"status"`
	Family         string                `json:"family,omitempty"`
	Deadline       int                   `json:"deadline,omitempty"`
	Deadlines      []Deadline            `json:"deadlines,omitempty"`
	NIST           *schema.PQCNISTStatus `json:"nist,omitempty"`
	DatasetVersion string                `json:"dataset_version"`
}

// Deadline is one source's cited schedule for a finding.
type Deadline struct {
	Source          string `json:"source"`
	DeprecatedAfter int    `json:"deprecated_after,omitempty"`
	DisallowedAfter int    `json:"disallowed_after,omitempty"`
	MigrateBy       int    `json:"migrate_by,omitempty"`
	Citation        string `json:"citation"`
}

// earliestYear is the first year the source sets; 0 when it sets none.
func (d *Deadline) earliestYear() int {
	year := 0
	for _, y := range []int{d.DeprecatedAfter, d.DisallowedAfter, d.MigrateBy} {
		if y != 0 && (year == 0 || y < year) {
			year = y
		}
	}
	return year
}

// ToSchema is the block as a scan report holds it. They share no memory.
func (c *Classification) ToSchema() *schema.PQCClassification {
	if c == nil {
		return nil
	}
	out := &schema.PQCClassification{Status: c.Status, Family: c.Family, Deadline: c.Deadline, NIST: cloneNIST(c.NIST), DatasetVersion: c.DatasetVersion}
	for _, d := range c.Deadlines {
		out.Deadlines = append(out.Deadlines, schema.PQCDeadline(d))
	}
	return out
}

// FromSchema is the inverse of ToSchema.
func FromSchema(s *schema.PQCClassification) *Classification {
	if s == nil {
		return nil
	}
	out := &Classification{Status: s.Status, Family: s.Family, Deadline: s.Deadline, NIST: cloneNIST(s.NIST), DatasetVersion: s.DatasetVersion}
	for _, d := range s.Deadlines {
		out.Deadlines = append(out.Deadlines, Deadline(d))
	}
	return out
}

func (c *Classification) clone() *Classification {
	if c == nil {
		return nil
	}
	out := *c
	out.Deadlines = slices.Clone(c.Deadlines)
	out.NIST = cloneNIST(c.NIST)
	return &out
}

func cloneNIST(n *schema.PQCNISTStatus) *schema.PQCNISTStatus {
	if n == nil {
		return nil
	}
	out := *n
	out.Missing = slices.Clone(n.Missing)
	return &out
}

// Classify classifies crypto-finder metadata, with the dates of the finding's
// own curve or key size. It returns nil when the metadata names no algorithm
// and states no cipher suite the dataset knows.
func Classify(metadata map[string]string) *Classification {
	f, ok := pqcdataset.Classify(metadata)
	if !ok {
		if !pqcdataset.NamesAlgorithm(metadata) {
			return nil
		}
		return &Classification{Status: string(pqcdataset.Unassessed), DatasetVersion: pqcdataset.Version()}
	}
	asset := pqcdataset.Asset{Family: f}
	if f.PQCStatus == pqcdataset.Vulnerable {
		// Only a vulnerable finding has dates, and reading its facts costs ten
		// times what Classify does.
		if a, ok := pqcdataset.AssetFromMetadata(metadata); ok {
			asset = a
		}
	}
	return classification(f, asset)
}

// ClassifyTLSGroups classifies a list of TLS key-exchange groups that are all
// offered, by their IANA names, such as a library's defaults. The peer picks
// the group, so the worst one decides: its status, the family of the first
// group that has it, and the soonest dates among the groups that have it, each
// by its own curve or size. It returns nil when no name is a known group.
func ClassifyTLSGroups(groups []string) *Classification {
	var (
		worst pqcdataset.Family
		asset pqcdataset.Asset
	)
	worstRank := -1
	for _, group := range groups {
		f, ok := pqcdataset.ResolveTLSGroup(group)
		if !ok {
			continue
		}
		rank := groupRank(f.PQCStatus)
		if rank < worstRank {
			continue
		}
		// The group's own name keeps its curve: secp256r1 and x25519 are both ECDH.
		a, ok := pqcdataset.AssetFromMetadata(map[string]string{
			"algorithmFamily": f.Name, "algorithmName": group, "algorithmPrimitive": "key-agree",
		})
		if !ok {
			a = pqcdataset.Asset{Family: f}
		}
		if rank > worstRank {
			worst, asset, worstRank = f, a, rank
		} else {
			asset.Parts = append(asset.Parts, a)
		}
	}
	if worstRank < 0 {
		return nil
	}
	return classification(worst, asset)
}

// groupRank orders the statuses of the groups a list offers, the worst highest.
func groupRank(status pqcdataset.Status) int {
	switch status {
	case pqcdataset.Vulnerable:
		return 3
	case pqcdataset.Hybrid:
		return 1
	case pqcdataset.Safe, pqcdataset.NotApplicable:
		return 0
	case pqcdataset.Unassessed:
		return 2
	}
	return 2 // a status a later dataset adds is not known to be safe
}

// namingFields are the metadata fields pqcdataset.NamesAlgorithm reads.
var namingFields = []string{"algorithmFamily", "materialAlgorithm", "algorithmName", "certificateAlgorithm", "signatureAlgorithm"}

// statingFields are the metadata fields, besides an algorithm's name, that
// state a suite, curve, group or size the dataset dates a finding by.
var statingFields = slices.Concat(curveFields, sizeFields, []string{
	parameterSetField, "protocolCipherSuites", "classicalAlgorithm", "algorithmPadding", "padding",
})

// curveFields and sizeFields state a curve or a size; parameterSetField states
// either.
var (
	curveFields       = []string{"ellipticCurve", "materialCurve", "curve"}
	sizeFields        = []string{"keyLength", "materialSize"}
	parameterSetField = "algorithmParameterSetIdentifier"
)

// ClassifyTLSDefaults classifies a TLS finding that states no algorithm, suite,
// curve or size by the key-exchange groups its library offers when the code
// configures none. The library is the finding's own purl when it has a version,
// its dependency otherwise. It returns nil for any other finding, and when the
// dataset does not know the defaults of that version.
func ClassifyTLSDefaults(metadata map[string]string, libraryPurl string, dep *Dependency) *Classification {
	if metadata["assetType"] != "protocol" || metadata["protocolType"] != "tls" || pqcdataset.NamesAlgorithm(metadata) ||
		slices.ContainsFunc(statingFields, func(key string) bool { return strings.TrimSpace(metadata[key]) != "" }) {
		return nil
	}
	library, version := libraryVersion(libraryPurl, dep)
	if library == "" || version == "" {
		return nil
	}
	groups, ok := pqcdataset.DefaultLibraries().DefaultTLSGroups(library, version)
	if !ok {
		return nil
	}
	return ClassifyTLSGroups(groups)
}

func libraryVersion(libraryPurl string, dep *Dependency) (library, version string) {
	if base, v, ok := purl.Split(libraryPurl); ok && v != "" {
		return base, v
	}
	if dep == nil {
		return "", ""
	}
	base, v, ok := purl.Split(dep.Purl)
	if !ok {
		return dep.Module, dep.Version
	}
	if dep.Version != "" {
		v = dep.Version
	}
	return base, v
}

// classification is the block of a family, dated by asset.
func classification(f pqcdataset.Family, asset pqcdataset.Asset) *Classification { //nolint:gocritic // the dataset passes both by value
	c := &Classification{Status: string(f.PQCStatus), Family: f.Name, DatasetVersion: pqcdataset.Version()}
	if f.PQCStatus == pqcdataset.Vulnerable {
		c.NIST = &schema.PQCNISTStatus{Status: schema.NISTUndated}
	}
	dates := pqcdataset.DeadlinesOf(asset)
	for i := range dates {
		d := &dates[i]
		if d.Source == pqcdataset.SourceNISTTransitions {
			c.NIST = nistStatus(d)
		}
		if year, ok := d.EarliestYear(); ok && (c.Deadline == 0 || year < c.Deadline) {
			c.Deadline = year
		}
		c.Deadlines = append(c.Deadlines, Deadline(d.Deadline))
	}
	return c
}

func nistStatus(d *pqcdataset.AssetDeadline) *schema.PQCNISTStatus {
	out := &schema.PQCNISTStatus{Status: string(d.Status), Basis: schema.BasisExact, URL: d.URL}
	if d.Inferred {
		out.Basis = schema.BasisInferred
	}
	for _, fact := range d.Missing {
		out.Missing = append(out.Missing, string(fact))
	}
	return out
}

// compareVersions compares two MAJOR.MINOR.PATCH versions; an unparsable one
// sorts first, so it is recomputed.
func compareVersions(a, b string) int {
	pa, okA := parseVersion(a)
	pb, okB := parseVersion(b)
	switch {
	case !okA && !okB:
		return 0
	case !okA:
		return -1
	case !okB:
		return 1
	}
	for i := range 3 {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	return 0
}

func parseVersion(v string) ([]int, bool) {
	parts := strings.Split(v, ".")
	if len(parts) != 3 {
		return nil, false
	}
	out := make([]int, 3)
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return nil, false
		}
		out[i] = n
	}
	return out, true
}
