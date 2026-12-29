// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"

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
		Status: string(a.Status), Family: a.Family, Reason: a.Reason, DatasetVersion: a.DatasetVersion,
	}
	for _, c := range a.Citations {
		out.Citations = append(out.Citations, ClassicalCitation(c))
	}
	for _, f := range a.Missing {
		out.Missing = append(out.Missing, string(f))
	}
	return out
}

// CurrentClassical returns the finding's classical assessment: the mined one
// when the API's dataset version or a newer one produced it, recomputed from
// the metadata otherwise (a report from before schema 1.11 carries none).
// Metadata values that are not strings are ignored.
func CurrentClassical(mined *ClassicalAssessment, metadata json.RawMessage) *ClassicalAssessment {
	if mined != nil && compareVersions(mined.DatasetVersion, pqcdataset.Version()) >= 0 {
		return mined
	}
	strs, ok := stringFields(metadata)
	if !ok {
		return nil
	}
	return ClassifyClassical(strs)
}
