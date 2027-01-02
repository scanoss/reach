// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"cmp"
	"encoding/json"
	"maps"
	"reflect"
	"slices"
	"strings"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
)

// A Refresher brings mined blocks up to this binary's dataset. It assesses each
// distinct metadata object once, so use one for all the findings of a report.
// It remembers only what follows from the metadata alone; the mined block and
// the library are read for every finding. The zero value is ready to use. It is
// not safe for concurrent use.
type Refresher struct {
	seen map[string]*assessed
}

// assessed is what one metadata object gives. The two blocks are computed on
// first use, since a stored classical block rarely needs its own again.
type assessed struct {
	fields        map[string]string
	opaque        bool // see stringFields
	captureOpaque bool // see stringFields

	pqcBlock               *Classification
	classicalBlock         *ClassicalAssessment
	pqcDone, classicalDone bool
}

func (r *Refresher) assess(metadata json.RawMessage) *assessed {
	if a, ok := r.seen[string(metadata)]; ok {
		return a
	}
	a := &assessed{}
	a.fields, a.opaque, a.captureOpaque = stringFields(metadata)
	if r.seen == nil {
		r.seen = map[string]*assessed{}
	}
	r.seen[string(metadata)] = a
	return a
}

// pqc is the metadata's post-quantum block. A field it states and this package
// cannot read may change the date, so the block then claims no exact one.
func (a *assessed) pqc() *Classification {
	if !a.pqcDone {
		a.pqcBlock, a.pqcDone = Classify(a.fields), true
		if a.opaque || (a.captureOpaque && a.datedByCapture()) {
			a.pqcBlock = a.pqcBlock.uncertain()
		}
	}
	return a.pqcBlock
}

// datedByCapture reports whether keyLengthCapture changes the metadata's block.
func (a *assessed) datedByCapture() bool {
	if a.fields["keyLengthCapture"] == "" {
		return false
	}
	without := maps.Clone(a.fields)
	delete(without, "keyLengthCapture")
	return !reflect.DeepEqual(a.pqcBlock, Classify(without))
}

func (a *assessed) classical() *ClassicalAssessment {
	if !a.classicalDone {
		a.classicalBlock, a.classicalDone = ClassifyClassical(a.fields), true
	}
	return a.classicalBlock
}

// uncertain is the block with the earliest dates its family can have, or its
// own when NIST disallows it already, marked as inferred.
func (c *Classification) uncertain() *Classification {
	if c == nil || c.NIST == nil || c.NIST.Basis == schema.BasisInferred {
		return c
	}
	if c.NIST.Status != schema.NISTDisallowed {
		return c.withNIST(familyDates(c, nil))
	}
	out := c.clone()
	out.NIST.Basis, out.NIST.Missing = schema.BasisInferred, []string{string(pqcdataset.FactIdentity)}
	return out
}

// Current is CurrentInLibrary for a finding whose library is not known.
func Current(mined *Classification, metadata json.RawMessage) *Classification {
	return CurrentInLibrary(mined, metadata, "", nil)
}

// CurrentInLibrary is Refresher.Current for one finding.
func CurrentInLibrary(mined *Classification, metadata json.RawMessage, libraryPurl string, dep *Dependency) *Classification {
	return new(Refresher).Current(mined, metadata, libraryPurl, dep)
}

// Current returns the finding's classification:
//
//   - The mined block, when this dataset version or a newer one wrote it and its
//     dates are the finding's own.
//   - Otherwise what the metadata gives now, with the schedules of sources this
//     dataset does not know. A finding with a mined block that states no
//     algorithm is read from its library's TLS defaults. Without a mined block
//     that is not done: nothing says the scan judged the defaults in use.
//   - A newer dataset's verdict stands: only its NIST dates are replaced.
//   - The mined verdict also stands when the metadata cannot replace it. Its
//     NIST dates are then the inferred ones of its family, or none.
//
// Metadata values that are not strings are ignored.
func (r *Refresher) Current(mined *Classification, metadata json.RawMessage, libraryPurl string, dep *Dependency) *Classification {
	if mined == nil || mined.Status == "" {
		return r.assess(metadata).pqc().clone()
	}
	age := compareVersions(mined.DatasetVersion, pqcdataset.Version())
	if age >= 0 && mined.trusted(age > 0) {
		return mined
	}
	a := r.assess(metadata)
	now := a.pqc()
	if now == nil && !a.opaque {
		now = ClassifyTLSDefaults(a.fields, libraryPurl, dep)
	}
	known := now != nil && now.Status != string(pqcdataset.Unassessed)
	same := known && now.Status == mined.Status && now.Family == mined.Family
	switch {
	case same && age > 0:
		return mined.withNIST(now)
	case same:
		out := now.clone()
		for _, d := range mined.Deadlines {
			if !isNIST(d.Source) && d.Source != pqcdataset.SourceCNSA2 {
				out.Deadlines = append(out.Deadlines, d)
			}
		}
		return out.ordered()
	case age <= 0 && now != nil && (known || mined.Status == now.Status):
		return now.clone()
	case known:
		// The metadata is read as another algorithm, so it dates nothing here.
		return mined.withNIST(familyDates(mined, nil))
	default:
		return mined.withNIST(familyDates(mined, a.fields))
	}
}

// trusted reports whether the block's dates are the finding's own and agree
// with each other. A newer dataset may use words this one does not know.
func (c *Classification) trusted(newer bool) bool {
	var nist *Deadline
	earliest := 0
	for i := range c.Deadlines {
		d := &c.Deadlines[i]
		if y := d.earliestYear(); y != 0 && (earliest == 0 || y < earliest) {
			earliest = y
		}
		if !isNIST(d.Source) {
			continue
		}
		if d.Source == pqcdataset.SourceNISTIR8547 || nist != nil {
			return false
		}
		nist = d
	}
	if c.Status != string(pqcdataset.Vulnerable) {
		return newer || (c.NIST == nil && nist == nil)
	}
	if c.NIST == nil || c.Deadline != earliest {
		return false
	}
	if c.NIST.Status == schema.NISTUndated {
		return nist == nil && c.NIST.Basis == "" && len(c.NIST.Missing) == 0
	}
	if nist == nil || nist.Citation == "" || c.NIST.URL == "" {
		return false
	}
	switch c.NIST.Basis {
	case schema.BasisExact:
		if len(c.NIST.Missing) != 0 {
			return false
		}
	case schema.BasisInferred:
		if len(c.NIST.Missing) == 0 {
			return false
		}
	default:
		return false
	}
	switch c.NIST.Status {
	case schema.NISTApproved:
		return nist.earliestYear() != 0
	case schema.NISTDeprecated:
		return nist.DeprecatedAfter == 0 && nist.DisallowedAfter != 0
	case schema.NISTDisallowed:
		return nist.earliestYear() == 0
	default:
		return newer && c.NIST.Status != ""
	}
}

// isNIST reports a NIST schedule, the superseded one or a current one.
func isNIST(source string) bool { return strings.HasPrefix(source, "NIST ") }

// withNIST is the block with the NIST dates of from, or none when from is nil.
// Its verdict, its dataset version and the other sources' schedules stay.
func (c *Classification) withNIST(from *Classification) *Classification {
	out := c.clone()
	out.NIST = nil
	out.Deadlines = slices.DeleteFunc(out.Deadlines, func(d Deadline) bool { return isNIST(d.Source) })
	if from != nil {
		from = from.clone()
		out.NIST = from.NIST
		for _, d := range from.Deadlines {
			if isNIST(d.Source) {
				out.Deadlines = append(out.Deadlines, d)
			}
		}
	}
	return out.ordered()
}

// ordered sorts the schedules as the dataset does, what is disallowed already
// first and then the closest year, and sets the earliest year.
func (c *Classification) ordered() *Classification {
	slices.SortStableFunc(c.Deadlines, func(a, b Deadline) int {
		return cmp.Or(cmp.Compare(a.earliestYear(), b.earliestYear()), cmp.Compare(b.rank(), a.rank()))
	})
	c.Deadline = 0
	for i := range c.Deadlines {
		if y := c.Deadlines[i].earliestYear(); y != 0 {
			c.Deadline = y
			break
		}
	}
	return c
}

// rank puts NIST's schedule before another of the same year.
func (d *Deadline) rank() int {
	if isNIST(d.Source) {
		return 1
	}
	return 0
}

// familyDates dates a mined verdict by its own family and what fields state
// beside it. The finding does not name that family itself, so the dates are
// always inferred. It is nil when the family is not one this dataset dates.
func familyDates(mined *Classification, fields map[string]string) *Classification {
	f, _, ok := pqcdataset.Resolve(mined.Family)
	if !ok || f.Name != mined.Family || f.PQCStatus != pqcdataset.Vulnerable || mined.Status != string(f.PQCStatus) {
		return nil
	}
	named := maps.Clone(fields)
	if named == nil {
		named = map[string]string{}
	}
	named["algorithmFamily"] = f.Name
	asset, ok := pqcdataset.AssetFromMetadata(named)
	if !ok || asset.Family.Name != f.Name {
		asset = pqcdataset.Asset{Family: f}
	}
	out := classification(f, asset)
	if out.NIST.Status != schema.NISTUndated && out.NIST.Basis == schema.BasisExact {
		out.NIST.Basis, out.NIST.Missing = schema.BasisInferred, []string{string(pqcdataset.FactIdentity)}
	}
	return out
}

// stringFields decodes a metadata object, keeping its string values. opaque is
// set when a field that states an algorithm or a fact about it has another type:
// the finding then states something this package cannot read. captureOpaque is
// set when operation or materialType has another type: they decide only whether
// keyLengthCapture is the size of the key.
func stringFields(metadata json.RawMessage) (strs map[string]string, opaque, captureOpaque bool) {
	if json.Unmarshal(metadata, &strs) == nil {
		return strs, false, false // what every producer writes
	}
	var fields map[string]any
	if json.Unmarshal(metadata, &fields) != nil {
		return nil, false, false
	}
	strs = make(map[string]string, len(fields))
	for k, v := range fields {
		if s, ok := v.(string); ok {
			strs[k] = s
		} else if v != nil && (k == "operation" || k == "materialType") {
			captureOpaque = true
		} else if v != nil && (slices.Contains(statingFields, k) || slices.Contains(namingFields, k) || k == "protocolVersion") {
			opaque = true
		}
	}
	return strs, opaque, captureOpaque
}
