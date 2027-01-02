// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"slices"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"
)

// ClassicalAssessment is one finding's classical security, as crypto-finder
// writes it into the scan report (schema 1.11 and later) and the API serves it. It is
// independent of the post-quantum block: MD5 is not_applicable to PQC and
// broken here.
type ClassicalAssessment struct {
	// Status is broken, deprecated, acceptable or unassessed; new values may
	// appear.
	Status string `json:"status"`
	// Family is the dataset family whose rule decided the status.
	Family string `json:"family,omitempty"`
	// DecidedBy names what decided the status: the family, or what is no family
	// (a protocol version "TLS 1.0", a suite property "static-rsa").
	DecidedBy string `json:"decided_by,omitempty"`
	// Reason says why, in English.
	Reason string `json:"reason,omitempty"`
	// Citations are the sources a broken or deprecated status rests on.
	Citations []ClassicalCitation `json:"citations,omitempty"`
	// Missing lists the facts an algorithm needed and the finding did not
	// carry (key_bits, curve, identity).
	Missing        []string `json:"missing,omitempty"`
	DatasetVersion string   `json:"dataset_version"`
}

// ClassicalCitation is one source a classical status rests on.
type ClassicalCitation struct {
	Document string `json:"document"`
	Section  string `json:"section,omitempty"`
	URL      string `json:"url,omitempty"`
}

// ClassifyClassical assesses crypto-finder metadata. It returns nil when the
// metadata names no algorithm. The dataset reads the key size from keyLength
// or materialSize and never guesses one: an RSA finding without it is
// unassessed with key_bits missing.
func ClassifyClassical(metadata map[string]string) *ClassicalAssessment {
	if !pqcdataset.NamesAlgorithm(metadata) {
		return nil
	}
	a, _ := pqcdataset.ClassifyClassical(metadata)
	out := &ClassicalAssessment{
		Status: string(a.Status), Family: a.Family, DecidedBy: a.Family, Reason: a.Reason, DatasetVersion: a.DatasetVersion,
	}
	if a.Component != "" {
		out.DecidedBy = a.Component
	}
	for _, c := range a.Citations {
		out.Citations = append(out.Citations, ClassicalCitation(c))
	}
	for _, f := range a.Missing {
		out.Missing = append(out.Missing, string(f))
	}
	return out
}

// sameClassicalRules gives, for a dataset version, the oldest one whose
// classical rules, names and TLS tables are the same, so that it assesses every
// finding alike. A dataset version with no entry recomputes every older block.
var sameClassicalRules = map[string]string{"1.9.1": "1.8.0"}

// CurrentClassical is Refresher.CurrentClassical for one finding.
func CurrentClassical(mined *ClassicalAssessment, metadata json.RawMessage) *ClassicalAssessment {
	return new(Refresher).CurrentClassical(mined, metadata)
}

// CurrentClassical returns the finding's classical assessment: the mined one
// when this dataset version, a newer one or an older one with the same rules
// wrote it, recomputed from the metadata otherwise (a report from before schema
// 1.11 carries none). The mined verdict also stands when the metadata alone
// gives none, since it may lack what the scan knew. Metadata values that are
// not strings are ignored.
func (r *Refresher) CurrentClassical(mined *ClassicalAssessment, metadata json.RawMessage) *ClassicalAssessment {
	if mined == nil || mined.Status == "" {
		return r.assess(metadata).classical().clone()
	}
	version := pqcdataset.Version()
	if compareVersions(mined.DatasetVersion, version) >= 0 {
		return r.withDecidedBy(mined, metadata)
	}
	if since, ok := sameClassicalRules[version]; ok && compareVersions(mined.DatasetVersion, since) >= 0 {
		out := mined.clone()
		out.DatasetVersion = version
		return r.withDecidedBy(out, metadata)
	}
	now := r.assess(metadata).classical()
	if now == nil || (!now.judged() && (mined.judged() || now.Family == "")) {
		return mined
	}
	return now.clone()
}

// judged reports whether the assessment reached a verdict.
func (a *ClassicalAssessment) judged() bool {
	return a.Status != string(pqcdataset.ClassicalUnassessed)
}

func (a *ClassicalAssessment) clone() *ClassicalAssessment {
	if a == nil {
		return nil
	}
	out := *a
	out.Citations = slices.Clone(a.Citations)
	out.Missing = slices.Clone(a.Missing)
	return &out
}

// withDecidedBy fills decided_by on a block mined before the field existed,
// when this dataset version reproduces the mined status and family.
func (r *Refresher) withDecidedBy(mined *ClassicalAssessment, metadata json.RawMessage) *ClassicalAssessment {
	if mined.DecidedBy != "" || mined.DatasetVersion != pqcdataset.Version() {
		return mined
	}
	now := r.assess(metadata).classical()
	if now == nil || now.Status != mined.Status || now.Family != mined.Family {
		return mined
	}
	out := *mined
	out.DecidedBy = now.DecidedBy
	return &out
}
