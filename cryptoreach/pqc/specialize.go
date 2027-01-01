// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"maps"
	"slices"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
)

// usageFields state no algorithm or parameter, and can still change an
// assessment.
var usageFields = []string{"operation", "algorithmPrimitive", "materialType", "protocolVersion"}

const (
	modeField  = "algorithmMode"
	suiteField = "protocolCipherSuites"
)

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
// its anchor. value is the metadata the value states.
//
// A value that states another algorithm, or the anchor's own with its curve or
// size, is assessed alone. One that adds no fact keeps the anchor's blocks. Any
// other is combined with the anchor's metadata, for each block by one rule:
//
//   - If the anchor's metadata, unmodified, gives what the block says, the
//     combined facts are assessed.
//   - If not, the block rests on evidence that the metadata no longer has. It
//     stays, unless value states a fact of the kind that the block rests on: a
//     cipher suite, or the curve, size or mode that decides for its family.
//
// The library's default groups count only in the first case: a fact that replaces
// evidence also says that the defaults are not in use. See saysSame for how
// blocks are compared.
func (r *Refresher) Specialize(anchor *Assessed, value map[string]string) (*Classification, *ClassicalAssessment) {
	own, err := json.Marshal(value)
	if err != nil { // a string map always encodes
		return nil, nil
	}
	alone := r.assess(own)
	if q := alone.pqc(); q != nil {
		same := anchor.PQC != nil && q.Family != "" && q.Family == anchor.PQC.Family
		if !same || (pqcdataset.NamesAlgorithm(value) && q.NIST != nil && q.settled()) {
			return q.clone(), alone.classical().clone()
		}
		value = withoutName(value, q.Family)
	}
	c := combine(anchor.Metadata, value)
	if !c.changed {
		return anchor.PQC.clone(), anchor.Classical.clone()
	}
	return r.specializePQC(anchor, &c), r.specializeClassical(anchor, &c, alone.classical())
}

func (r *Refresher) specializePQC(anchor *Assessed, c *combined) *Classification {
	stored := anchor.PQC
	if stored == nil {
		return r.Current(nil, c.metadata, "", nil)
	}
	base := r.assess(anchor.Metadata)
	before := base.pqc()
	if before == nil && !base.opaque {
		before = ClassifyTLSDefaults(base.fields, anchor.LibraryPurl, anchor.Dependency)
	}
	if !stored.saysSame(before) {
		var decides []string
		if bare := Classify(map[string]string{"algorithmFamily": stored.Family}); bare != nil && bare.NIST != nil {
			decides = bare.NIST.Missing
		}
		if !c.replaces(decides) {
			return stored.clone()
		}
	}
	verdict := stored.clone()
	verdict.NIST = nil // so that the dates are read again
	now := r.Current(verdict, c.metadata, anchor.LibraryPurl, anchor.Dependency)
	newer := stored.age() > 0
	if (stored.NIST != nil && stored.trusted(newer) && stored.saysSame(now)) ||
		(!c.parameter() && stored.settled() && !now.settled()) {
		return stored.clone()
	}
	return now
}

// specializeClassical is specializePQC for the classical block. alone is what
// the value gives by itself.
func (r *Refresher) specializeClassical(anchor *Assessed, c *combined, alone *ClassicalAssessment) *ClassicalAssessment {
	stored := anchor.Classical
	if stored == nil {
		return r.CurrentClassical(nil, c.metadata)
	}
	// An unassessed block rests on no evidence, so there is none to lose.
	if stored.judged() && !stored.saysSame(r.assess(anchor.Metadata).classical()) {
		if alone != nil && alone.judged() && alone.Family != stored.Family {
			return alone.clone() // the value names another algorithm beside the anchor's
		}
		if !c.replaces(classicalFacts(stored.Family)) {
			return stored.clone()
		}
	}
	now := r.assess(c.metadata).classical()
	if now == nil {
		// The metadata names nothing, and the stored blocks say the family. The
		// post-quantum one says the algorithm's: the classical one may say the
		// hash of a cipher suite.
		family := stored.Family
		if anchor.PQC != nil && anchor.PQC.Family != "" {
			family = anchor.PQC.Family
		}
		fields, _ := stringFields(c.metadata)
		fields["algorithmFamily"] = family
		now = ClassifyClassical(fields)
	}
	if now == nil || stored.saysSame(now) {
		return stored.clone()
	}
	// Another name for the same family may drop the size or mode that the
	// anchor's name had.
	if c.name && !c.parameter() && now.weaker(stored) {
		return stored.clone()
	}
	return now.clone()
}

// classicalFacts are the facts that the classical verdict of a family rests on,
// as combined.replaces reads them: the ones it cannot be judged without, or the
// mode when one changes its verdict.
func classicalFacts(family string) []string {
	bare := ClassifyClassical(map[string]string{"algorithmFamily": family})
	if bare == nil {
		return nil
	}
	if !bare.judged() {
		return bare.Missing
	}
	if ecb := ClassifyClassical(map[string]string{"algorithmFamily": family, modeField: "ECB"}); ecb.Status != bare.Status {
		return []string{modeField}
	}
	return nil
}

// weaker reports whether a is a less severe verdict than other, or none.
func (a *ClassicalAssessment) weaker(other *ClassicalAssessment) bool {
	severity := []string{string(pqcdataset.ClassicalAcceptable), string(pqcdataset.ClassicalDeprecated), string(pqcdataset.ClassicalBroken)}
	return slices.Index(severity, a.Status) < slices.Index(severity, other.Status)
}

// age compares the dataset that wrote the block with this binary's.
func (c *Classification) age() int { return compareVersions(c.DatasetVersion, pqcdataset.Version()) }

// saysSame reports whether the stored block c says of a finding what other, read
// with this binary's dataset, says. Both need the same status and family, and
// dates that rest on the same facts: the same basis and missing facts. What only
// a dataset changes is not compared: the version, superseded or incoherent NIST
// dates, other sources and, for a block of another version, NIST's years.
func (c *Classification) saysSame(other *Classification) bool {
	if other == nil || c.Status != other.Status || c.Family != other.Family {
		return false
	}
	age := c.age()
	if c.NIST == nil || !c.trusted(age > 0) {
		return true
	}
	if other.NIST == nil || c.NIST.Basis != other.NIST.Basis || !slices.Equal(c.NIST.Missing, other.NIST.Missing) {
		return false
	}
	return age != 0 || (c.NIST.Status == other.NIST.Status && c.nistYears() == other.nistYears())
}

// nistYears are the deprecated_after and disallowed_after years of NIST.
func (c *Classification) nistYears() (years [2]int) {
	for _, d := range c.Deadlines {
		if isNIST(d.Source) {
			years = [2]int{d.DeprecatedAfter, d.DisallowedAfter}
		}
	}
	return years
}

// settled reports whether the block needs no other fact: its NIST dates are
// certain, NIST gives none, or its status has no dates.
func (c *Classification) settled() bool {
	return c != nil && c.Status != string(pqcdataset.Unassessed) &&
		(c.Status != string(pqcdataset.Vulnerable) || (c.NIST != nil && c.NIST.Basis != schema.BasisInferred))
}

// saysSame is Classification.saysSame for the classical block: the same status,
// family and, when both state it, deciding part. The reason, the citations and
// the version are the dataset's.
func (a *ClassicalAssessment) saysSame(other *ClassicalAssessment) bool {
	return other != nil && a.Status == other.Status && a.Family == other.Family &&
		(a.DecidedBy == "" || other.DecidedBy == "" || a.DecidedBy == other.DecidedBy)
}

// withoutName is value without the names that only repeat family.
func withoutName(value map[string]string, family string) map[string]string {
	value = maps.Clone(value)
	maps.DeleteFunc(value, func(key, v string) bool {
		return slices.Contains(namingFields, key) && strings.EqualFold(strings.TrimSpace(v), family)
	})
	return value
}

// combined is an anchor's metadata with the facts of a value, and the kinds of
// fact that the value adds or changes.
type combined struct {
	metadata                       json.RawMessage
	name, curve, size, mode, suite bool
	changed                        bool
}

// parameter reports whether the value states more than a name or a use.
func (c *combined) parameter() bool { return c.curve || c.size || c.mode || c.suite }

// replaces reports whether the value states a cipher suite or one of the facts
// in decides, which are the dataset's words for missing facts or modeField.
func (c *combined) replaces(decides []string) bool {
	return c.suite || slices.ContainsFunc(decides, func(fact string) bool {
		switch fact {
		case string(pqcdataset.FactCurve):
			return c.curve || c.size // a size can contradict the curve
		case string(pqcdataset.FactKeyBits), string(pqcdataset.FactDHGroup):
			return c.size
		case modeField:
			return c.mode
		}
		return false
	})
}

// combine puts the facts of value over the anchor's metadata. A curve that value
// states replaces the anchor's curve and size, and a size replaces its size.
func combine(anchor json.RawMessage, value map[string]string) combined {
	var fields map[string]any
	if json.Unmarshal(anchor, &fields) != nil || fields == nil {
		fields = map[string]any{}
	}
	differs := func(key string) bool {
		return strings.TrimSpace(value[key]) != "" && fields[key] != value[key]
	}
	set := differs(parameterSetField) // a curve or a size
	c := combined{
		name:  slices.ContainsFunc(namingFields, differs),
		curve: set || slices.ContainsFunc(curveFields, differs),
		size:  set || slices.ContainsFunc(sizeFields, differs),
		mode:  differs(modeField),
		suite: differs(suiteField),
	}
	c.changed = c.name || c.parameter() || slices.ContainsFunc(slices.Concat(statingFields, usageFields), differs)
	if !c.changed {
		return c
	}
	if c.curve || c.size {
		for _, key := range append([]string{parameterSetField}, sizeFields...) {
			delete(fields, key)
		}
	}
	if c.curve {
		for _, key := range curveFields {
			delete(fields, key)
		}
	}
	for key, v := range value {
		if strings.TrimSpace(v) != "" {
			fields[key] = v
		}
	}
	metadata, err := json.Marshal(fields)
	c.metadata, c.changed = metadata, err == nil
	return c
}
