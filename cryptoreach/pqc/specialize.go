// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"slices"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"
)

// usageFields state no algorithm or parameter, and can still change an
// assessment.
var usageFields = []string{"operation", "algorithmPrimitive", "algorithmMode", "materialType", "protocolVersion"}

// Assessed is a finding with its blocks, and the library its TLS defaults are
// read from.
type Assessed struct {
	PQC         *Classification
	Classical   *ClassicalAssessment
	Metadata    json.RawMessage
	LibraryPurl string
	Dependency  *Dependency
}

// Specialize returns the blocks of the finding that a parameter value adds to
// its anchor. value is the metadata the value states:
//
//   - A value that states an algorithm, by name or by a cipher suite of another
//     family, is assessed alone.
//   - One that adds a fact, such as a size, curve or operation, is assessed with
//     the anchor's facts.
//   - Any other keeps the anchor's blocks.
func (r *Refresher) Specialize(anchor *Assessed, value map[string]string) (*Classification, *ClassicalAssessment) {
	own, err := json.Marshal(value)
	if err != nil { // a string map always encodes
		return nil, nil
	}
	suite := r.assess(own).pqc()
	if pqcdataset.NamesAlgorithm(value) || (suite != nil && anchor.PQC != nil && suite.Family != anchor.PQC.Family) {
		return r.Current(nil, own, "", nil), r.CurrentClassical(nil, own)
	}
	metadata, parameter, changed := overlay(anchor.Metadata, value)
	if !changed {
		return anchor.PQC.clone(), anchor.Classical.clone()
	}
	verdict := anchor.PQC.clone()
	if verdict != nil {
		verdict.NIST = nil // so that the dates are read again
	}
	classical := r.CurrentClassical(nil, metadata)
	if anchor.Classical != nil && !parameter && (classical == nil || !classical.judged()) {
		classical = anchor.Classical.clone()
	}
	return r.Current(verdict, metadata, anchor.LibraryPurl, anchor.Dependency), classical
}

// overlay is the anchor's metadata with the facts of value. A curve that value
// states replaces the anchor's curve and size, and a size replaces its size.
// parameter reports whether value states another curve or size, and changed
// whether it states any fact the anchor does not.
func overlay(anchor json.RawMessage, value map[string]string) (metadata json.RawMessage, parameter, changed bool) {
	var fields map[string]any
	if json.Unmarshal(anchor, &fields) != nil || fields == nil {
		fields = map[string]any{}
	}
	differs := func(key string) bool {
		return strings.TrimSpace(value[key]) != "" && fields[key] != value[key]
	}
	curve := slices.ContainsFunc(curveFields, differs) || differs(parameterSetField)
	parameter = curve || slices.ContainsFunc(sizeFields, differs)
	changed = parameter || slices.ContainsFunc(statingFields, differs) || slices.ContainsFunc(usageFields, differs)
	if !changed {
		return anchor, false, false
	}
	if parameter {
		replaced := append([]string{parameterSetField}, sizeFields...)
		if curve {
			replaced = append(replaced, curveFields...)
		}
		for _, key := range replaced {
			delete(fields, key)
		}
	}
	for key, v := range value {
		if strings.TrimSpace(v) != "" {
			fields[key] = v
		}
	}
	metadata, err := json.Marshal(fields)
	return metadata, parameter, err == nil
}
