// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

// Package pqc classifies served findings for post-quantum risk and assesses
// their classical security with the shared PQC dataset, so a dataset release reaches mined findings without re-mining.
// The application reachability response (cryptoreach) serves its blocks; the
// SCANOSS API and the offline client therefore classify alike.
package pqc

import (
	"encoding/json"
	"strconv"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
	"github.com/scanoss/reach/purl"
)

// Classification is one finding's post-quantum block. The scan report and the
// API carry the same type.
type Classification = schema.PQCClassification

// Deadline is one source's cited schedule for a finding.
type Deadline = schema.PQCDeadline

// Classify classifies crypto-finder metadata, with the dates of the finding's
// own curve or key size. It returns nil when the metadata names no algorithm.
func Classify(metadata map[string]string) *Classification {
	if !pqcdataset.NamesAlgorithm(metadata) {
		return nil
	}
	f, ok := pqcdataset.Classify(metadata)
	if !ok {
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

// ClassifyTLSDefaults classifies a TLS finding that names no algorithm by the
// key-exchange groups its library offers when the code configures none. The
// library is the finding's own purl when it has a version, its dependency
// otherwise. It returns nil for any other finding, and when the dataset does
// not know the defaults of that version.
func ClassifyTLSDefaults(metadata map[string]string, libraryPurl string, dep *Dependency) *Classification {
	if metadata["assetType"] != "protocol" || metadata["protocolType"] != "tls" || pqcdataset.NamesAlgorithm(metadata) {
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

// Current is CurrentInLibrary for a finding whose library is not known.
func Current(mined *Classification, metadata json.RawMessage) *Classification {
	return CurrentInLibrary(mined, metadata, "", nil)
}

// CurrentInLibrary returns the finding's classification: the mined one when the
// API's dataset version or a newer one produced it with per-finding dates,
// recomputed from the metadata otherwise. A mined block whose metadata names no
// algorithm came from its library's TLS defaults, so it is recomputed from
// those. Metadata values that are not strings are ignored.
func CurrentInLibrary(mined *Classification, metadata json.RawMessage, libraryPurl string, dep *Dependency) *Classification {
	current := mined != nil && compareVersions(mined.DatasetVersion, pqcdataset.Version()) >= 0
	if current && !familyDated(mined) {
		return mined
	}
	strs, _ := stringFields(metadata) // malformed metadata names no algorithm
	now := Classify(strs)
	if now == nil && mined != nil {
		now = ClassifyTLSDefaults(strs, libraryPurl, dep)
	}
	if current && (now == nil || now.Status != mined.Status || now.Family != mined.Family) {
		// A newer dataset's verdict stands. Without NIST it does not claim
		// that its dates are the finding's own.
		return mined
	}
	return now
}

// familyDated reports whether a block carries its family's dates: a producer
// with a current dataset that still asks for those writes the superseded ones.
func familyDated(c *Classification) bool {
	return c.Status == string(pqcdataset.Vulnerable) && c.NIST == nil
}

// stringFields decodes a metadata object, keeping its string values.
func stringFields(metadata json.RawMessage) (map[string]string, bool) {
	var fields map[string]any
	if err := json.Unmarshal(metadata, &fields); err != nil {
		return nil, false
	}
	strs := make(map[string]string, len(fields))
	for k, v := range fields {
		if s, ok := v.(string); ok {
			strs[k] = s
		}
	}
	return strs, true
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
