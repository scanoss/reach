// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"reflect"
	"strconv"
	"strings"
	"testing"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
)

type facts map[string]string

func (f facts) json(t *testing.T) json.RawMessage {
	t.Helper()
	raw, err := json.Marshal(f)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func (f facts) assessed(t *testing.T) *Assessed {
	t.Helper()
	return &Assessed{PQC: Classify(f), Classical: ClassifyClassical(f), Metadata: f.json(t), LibraryPurl: bctls}
}

var (
	x25519Facts  = facts{"algorithmName": "X25519"}
	p384Facts    = facts{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384", "keyLength": "384"}
	rsa1024Facts = facts{"algorithmFamily": "RSA", "keyLength": "1024"}
	hybridFacts  = facts{"algorithmName": "X25519MLKEM768"}
	ecbFacts     = facts{"algorithmFamily": "AES", "algorithmMode": "ECB"}

	rsaSuiteFacts = facts{"assetType": "protocol", "protocolType": "tls", "algorithmName": "AES128-SHA"}
)

// A value that says nothing of the algorithm keeps the anchor's blocks, whether
// or not the anchor's metadata still supports them.
func TestSpecializeKeepsTheAnchor(t *testing.T) {
	anchors := map[string]*Assessed{}
	for name, f := range map[string]facts{"X25519": x25519Facts, "P-384": p384Facts, "RSA-1024": rsa1024Facts, "hybrid": hybridFacts, "AES-ECB": ecbFacts} {
		anchors[name] = f.assessed(t)
		bare := f.assessed(t)
		bare.Metadata = nil
		anchors[name+" without metadata"] = bare
	}
	anchors["library defaults"] = &Assessed{PQC: ClassifyTLSGroups([]string{"x25519"}), Metadata: json.RawMessage(tlsNoAlgorithm), LibraryPurl: bctls}
	newer := p384Facts.assessed(t)
	newer.PQC.DatasetVersion, newer.Classical.DatasetVersion = "99.0.0", "99.0.0"
	anchors["newer dataset"] = newer
	anchors["no blocks"] = &Assessed{Metadata: json.RawMessage(`{}`)}
	for name, anchor := range anchors {
		for _, value := range []facts{nil, {"assetType": "protocol", "protocolType": "tls"}, {"ellipticCurve": " "}, {"api": "x"}} {
			q, c := new(Refresher).Specialize(anchor, value)
			if !reflect.DeepEqual(q, anchor.PQC) || !reflect.DeepEqual(c, anchor.Classical) {
				t.Errorf("%s with %v: %+v %+v, want the anchor's", name, value, q, c)
			}
			if q != nil && q == anchor.PQC {
				t.Errorf("%s with %v: shares the anchor's block", name, value)
			}
		}
		// An operation alone never costs a verdict.
		q, c := new(Refresher).Specialize(anchor, facts{"operation": "sign"})
		if anchor.PQC != nil && (q == nil || q.Status != anchor.PQC.Status || q.Family != anchor.PQC.Family) {
			t.Errorf("%s with an operation: %+v, want %+v", name, q, anchor.PQC)
		}
		if anchor.Classical != nil && (c == nil || c.Status != anchor.Classical.Status || c.Family != anchor.Classical.Family) {
			t.Errorf("%s with an operation: %+v, want %+v", name, c, anchor.Classical)
		}
	}
}

// A value that adds a fact is assessed with the anchor's.
func TestSpecializeAddsFacts(t *testing.T) {
	const (
		tlsRSA   = "TLS_RSA_WITH_AES_128_CBC_SHA"
		exact    = schema.BasisExact
		inferred = schema.BasisInferred
	)
	tls := func(suite string) facts {
		return facts{"assetType": "protocol", "protocolType": "tls", "protocolCipherSuites": suite}
	}
	for _, tc := range []struct {
		name          string
		anchor, value facts
		family, nist  string
		basis         string
		deadline      int
		classical     string
	}{
		{"operation", x25519Facts, facts{"operation": "derive"}, "ECDH", schema.NISTUndated, "", 2030, "acceptable"},
		{"operation", p384Facts, facts{"operation": "sign"}, "ECDSA", schema.NISTApproved, exact, 2028, "acceptable"},
		{"curve", facts{"algorithmFamily": "ECDSA"}, facts{"ellipticCurve": "P-384"}, "ECDSA", schema.NISTApproved, exact, 2028, "acceptable"},
		{"another curve", p384Facts, facts{"curve": "P-256"}, "ECDSA", schema.NISTDeprecated, exact, 2027, "acceptable"},
		{"curve that contradicts the name", x25519Facts, facts{"ellipticCurve": "P-256"}, "ECDH", schema.NISTDeprecated, inferred, 2027, "unassessed"},
		{"size", facts{"algorithmFamily": "RSA"}, facts{"keyLength": "1024"}, "RSA", schema.NISTDisallowed, exact, 2030, "deprecated"},
		{"another size", rsa1024Facts, facts{"materialSize": "3072"}, "RSA", schema.NISTApproved, exact, 2028, "acceptable"},
		{"size of the same curve", facts{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"}, facts{"keyLength": "384"}, "ECDSA", schema.NISTApproved, exact, 2028, "acceptable"},
		{"mode", facts{"algorithmFamily": "AES"}, facts{"algorithmMode": "ECB"}, "AES", "", "", 0, "deprecated"},
		{"unknown size", rsa1024Facts, facts{"keyLength": "x"}, "RSA", schema.NISTApproved, inferred, 2028, "unassessed"},
		{"suite of the family", rsa1024Facts, tls(tlsRSA), "RSA", schema.NISTDisallowed, exact, 2030, "deprecated"},
		// The anchor's own family is not another algorithm, whatever spells it.
		{"same family named", p384Facts, facts{"algorithmFamily": "ECDSA"}, "ECDSA", schema.NISTApproved, exact, 2028, "acceptable"},
		{"same family, other spelling", facts{"algorithmName": "ECDSA-P384"}, facts{"algorithmName": "SHA256withECDSA"}, "ECDSA", schema.NISTApproved, exact, 2028, "acceptable"},
		{"same family with its curve", facts{"algorithmName": "ECDSA-P384"}, facts{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"}, "ECDSA", schema.NISTDeprecated, exact, 2027, "acceptable"},
		{"same family, mode in the anchor's name", facts{"algorithmName": "AES/ECB/PKCS5Padding"}, facts{"algorithmName": "AES-256"}, "AES", "", "", 0, "deprecated"},
		{"same family, mode in its name", facts{"algorithmFamily": "AES"}, facts{"algorithmName": "AES/ECB/PKCS5Padding"}, "AES", "", "", 0, "deprecated"},
		// Another algorithm: nothing of the anchor is left.
		{"suite of another family", p384Facts, tls(tlsRSA), "RSA", schema.NISTDisallowed, exact, 2030, ""},
		{"RSA on X25519", x25519Facts, facts{"algorithmFamily": "RSA"}, "RSA", schema.NISTApproved, inferred, 2028, "unassessed"},
		{"ECDSA on RSA-1024", rsa1024Facts, facts{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"}, "ECDSA", schema.NISTApproved, exact, 2028, "acceptable"},
		{"unknown name", rsa1024Facts, facts{"algorithmFamily": "Kupyna"}, "", "", "", 0, "unassessed"},
	} {
		q, c := new(Refresher).Specialize(tc.anchor.assessed(t), tc.value)
		if q == nil || q.Family != tc.family || q.Deadline != tc.deadline || nistWord(q) != tc.nist || (q.NIST != nil && q.NIST.Basis != tc.basis) {
			t.Errorf("%s on %v: %+v %+v, want %+v", tc.name, tc.anchor, q, q.NIST, tc)
		}
		classical := ""
		if c != nil {
			classical = c.Status
		}
		if classical != tc.classical {
			t.Errorf("%s on %v: classical %+v, want %q", tc.name, tc.anchor, c, tc.classical)
		}
	}
}

// A stored verdict stays when the metadata lacks what it needs, whatever
// version wrote it and whether or not the family is still there.
func TestStoredVerdictsOutliveTheirFacts(t *testing.T) {
	for _, full := range []facts{x25519Facts, p384Facts, rsa1024Facts, hybridFacts, ecbFacts, {"algorithmFamily": "MD5"}} {
		family := Classify(full).Family
		left := []facts{nil, {"operation": "sign"}, {"algorithmFamily": "Kupyna"}}
		if full["algorithmFamily"] != "" && full["algorithmMode"] == "" {
			left = append(left, facts{"algorithmFamily": family})
		}
		for _, metadata := range left {
			for _, version := range []string{"1.7.0", "1.8.0", pqcdataset.Version(), "99.0.0"} {
				for _, decided := range []bool{true, false} {
					classical := ClassifyClassical(full)
					classical.DatasetVersion = version
					if !decided {
						classical.DecidedBy = ""
					}
					if got := CurrentClassical(classical, metadata.json(t)); got == nil || got.Status != classical.Status || got.Family != classical.Family {
						t.Errorf("%v stored by %s, %v left: classical %+v, want %s", full, version, metadata, got, classical.Status)
					}
				}
				q := Classify(full)
				q.DatasetVersion = version
				if got := Current(q, metadata.json(t)); got == nil || got.Status != q.Status || got.Family != family {
					t.Errorf("%v stored by %s, %v left: %+v, want %s", full, version, metadata, got, q.Status)
				}
			}
		}
	}
	// With the same rules, another verdict means that the metadata lost a fact.
	ecb := ClassifyClassical(ecbFacts)
	ecb.DatasetVersion, ecb.DecidedBy = "1.8.0", ""
	if got := CurrentClassical(ecb, json.RawMessage(`{"algorithmFamily":"AES"}`)); got.Status != "deprecated" {
		t.Errorf("AES without its mode = %+v, want the stored verdict", got)
	}
	// Facts that are there replace an old verdict.
	old := &ClassicalAssessment{Status: "deprecated", Family: "RSA", DatasetVersion: "1.7.0"}
	if got := CurrentClassical(old, json.RawMessage(`{"algorithmFamily":"RSA","keyLength":"3072"}`)); got.Status != "acceptable" {
		t.Errorf("RSA-3072 = %+v", got)
	}
}

// A field that decides the date and cannot be read leaves no exact date, and no
// claim that NIST gives none.
func TestUnreadableFactsAreNotExact(t *testing.T) {
	for _, named := range []string{
		`"algorithmName":"secp384r1"`, `"algorithmName":"X25519"`, `"algorithmFamily":"ECDSA","ellipticCurve":"P-384"`,
		`"algorithmFamily":"RSA","algorithmName":"RSA-2048"`, `"algorithmName":"TLS_RSA_WITH_AES_128_CBC_SHA"`,
	} {
		for _, field := range append([]string{"protocolVersion"}, statingFields...) {
			if strings.Contains(named, `"`+field+`"`) {
				continue
			}
			metadata := json.RawMessage(`{"assetType":"protocol","protocolType":"tls",` + named + `,"` + field + `":["x"]}`)
			for _, mined := range []*Classification{nil, oldBlock(t, "ECDH", "1.8.0")} {
				if got := CurrentInLibrary(mined, metadata, bctls, nil); got == nil || got.NIST == nil || got.NIST.Basis != schema.BasisInferred || len(got.NIST.Missing) == 0 {
					t.Errorf("%s: %+v, want an inferred date", metadata, got)
				} else if strings.Contains(named, "TLS_RSA") && got.NIST.Status != schema.NISTDisallowed {
					t.Errorf("%s: %+v, want it still disallowed", metadata, got.NIST)
				}
			}
		}
	}
	absent := json.RawMessage(`{"algorithmFamily":"ECDSA","ellipticCurve":"P-384","keyLength":null,"api":["x"]}`)
	if got := Current(nil, absent); got.NIST.Basis != schema.BasisExact {
		t.Errorf("null and unrelated fields: %+v, want exact", got.NIST)
	}
}

// Every cell states what the rule of Specialize gives: "=" is the anchor's own
// verdict and dates; otherwise the year and basis of the date, and the classical
// status.
func TestSpecializeRule(t *testing.T) {
	const (
		same    = "="
		broken  = "0 | broken"               // MD5 alone
		suite   = "2030 disallowed exact |"  // the RSA suite alone, which states no classical algorithm
		unknown = "2027 deprecated inferred" // an elliptic curve that is not known
		p256    = "2027 deprecated exact"    // P-256
		rsa3072 = "2028 approved exact"      // RSA of 128 bits of security
		rsaDate = "2028 approved inferred"   // RSA whose size or name is not in the metadata
		static  = "2030 disallowed exact"    // RSA key transport
	)
	values := []struct {
		name  string
		value facts
	}{
		{"nothing", facts{}},
		{"operation", facts{"operation": "sign"}},
		{"size", facts{"keyLength": "3072"}},
		{"curve", facts{"ellipticCurve": "P-256"}},
		{"mode", facts{"algorithmMode": "GCM"}},
		{"suite", facts{"assetType": "protocol", "protocolType": "tls", "protocolCipherSuites": "TLS_RSA_WITH_AES_128_CBC_SHA"}},
		{"same family", nil},
		{"another algorithm", facts{"algorithmFamily": "MD5"}},
	}
	const full, family, empty = "full", "family only", "empty"
	for _, tc := range []struct {
		anchor string
		facts  facts
		stored string // what metadata is left
		want   [8]string
	}{
		// X25519 states its own curve, which a size does not change and another
		// curve contradicts. Without the name, a size or curve replaces it.
		{"X25519", x25519Facts, full, [8]string{same, same, same, unknown + " | unassessed", same, suite, same, broken}},
		{"X25519", x25519Facts, family, [8]string{same, same, unknown + " | unassessed", p256 + " | acceptable", same, suite, same, broken}},
		{"X25519", x25519Facts, empty, [8]string{same, same, unknown + " | unassessed", unknown + " | acceptable", same, suite, same, broken}},
		// 3072 bits contradict P-384, whose own date is then not certain.
		{"P-384", p384Facts, full, [8]string{same, same, "2028 approved inferred | acceptable", p256 + " | acceptable", same, suite, same, broken}},
		{"P-384", p384Facts, family, [8]string{same, same, unknown + " | unassessed", p256 + " | acceptable", same, suite, same, broken}},
		{"P-384", p384Facts, empty, [8]string{same, same, unknown + " | unassessed", unknown + " | acceptable", same, suite, same, broken}},
		// Without a curve only a curve settles the date.
		{"ECDSA", facts{"algorithmFamily": "ECDSA"}, full, [8]string{same, same, same, p256 + " | acceptable", same, suite, same, broken}},
		{"ECDSA", facts{"algorithmFamily": "ECDSA"}, family, [8]string{same, same, same, p256 + " | acceptable", same, suite, same, broken}},
		{"ECDSA", facts{"algorithmFamily": "ECDSA"}, empty, [8]string{same, same, same, unknown + " | acceptable", same, suite, same, broken}},
		// A curve contradicts RSA; it does not replace a stored size. The suite is
		// RSA's own, and its SHA-1 is deprecated.
		{"RSA-1024", rsa1024Facts, full, [8]string{same, same, rsa3072 + " | acceptable", rsaDate + " | unassessed", same, same, same, broken}},
		{"RSA-1024", rsa1024Facts, family, [8]string{same, same, rsa3072 + " | acceptable", same, same, same, same, broken}},
		{"RSA-1024", rsa1024Facts, empty, [8]string{same, same, rsaDate + " | acceptable", same, same, same, same, broken}},
		{"RSA", facts{"algorithmFamily": "RSA"}, full, [8]string{same, same, rsa3072 + " | acceptable", same, same, static + " | deprecated", same, broken}},
		{"RSA", facts{"algorithmFamily": "RSA"}, family, [8]string{same, same, rsa3072 + " | acceptable", same, same, static + " | deprecated", same, broken}},
		{"RSA", facts{"algorithmFamily": "RSA"}, empty, [8]string{same, same, rsaDate + " | acceptable", same, same, static + " | deprecated", same, broken}},
		// Only another mode replaces ECB.
		{"AES-ECB", ecbFacts, full, [8]string{same, same, same, same, "0 | acceptable", suite, same, broken}},
		{"AES-ECB", ecbFacts, family, [8]string{same, same, same, same, "0 | acceptable", suite, same, broken}},
		{"AES-ECB", ecbFacts, empty, [8]string{same, same, same, same, "0 | acceptable", suite, same, broken}},
		// No parameter changes a hybrid.
		{"hybrid", hybridFacts, full, [8]string{same, same, same, same, same, suite, same, broken}},
		{"hybrid", hybridFacts, family, [8]string{same, same, same, same, same, suite, same, broken}},
		{"hybrid", hybridFacts, empty, [8]string{same, same, same, same, same, suite, same, broken}},
		// Equal years with another basis are not the same evidence.
		{"RSA-3072", facts{"algorithmFamily": "RSA", "keyLength": "3072"}, family, [8]string{same, same, same, same, same, static + " | deprecated", same, broken}},
		// The classical verdict is the SHA-1 of the suite, which the algorithm's
		// size or mode does not replace.
		{"RSA suite", rsaSuiteFacts, full, [8]string{same, same, same, "2030 disallowed inferred | deprecated", same, same, same, broken}},
		{"RSA suite", rsaSuiteFacts, family, [8]string{same, same, rsa3072 + " | deprecated", same, same, same, same, broken}},
		{"RSA suite", rsaSuiteFacts, empty, [8]string{same, same, rsaDate + " | deprecated", same, same, same, same, broken}},
		// The defaults stop counting when the value states a group or a size. They
		// store no classical block, so the family that is left gives its own.
		{"library defaults", nil, full, [8]string{same, same, unknown + " |", unknown + " |", same, suite, same, broken}},
		{"library defaults", nil, family, [8]string{same, p256 + " | unassessed", unknown + " | unassessed", p256 + " | acceptable", p256 + " | unassessed", suite, same, broken}},
		{"library defaults", nil, empty, [8]string{same, same, unknown + " |", unknown + " |", same, suite, same, broken}},
	} {
		anchor := &Assessed{Metadata: json.RawMessage(tlsNoAlgorithm), LibraryPurl: bctls}
		if tc.facts == nil {
			anchor.PQC = ClassifyTLSDefaults(map[string]string{"assetType": "protocol", "protocolType": "tls"}, bctls, nil)
		} else {
			anchor = tc.facts.assessed(t)
		}
		switch tc.stored {
		case family:
			anchor.Metadata = facts{"algorithmFamily": anchor.PQC.Family}.json(t)
		case empty:
			anchor.Metadata = json.RawMessage(`{}`)
		}
		for i, v := range values {
			value := v.value
			if value == nil {
				value = facts{"algorithmFamily": anchor.PQC.Family}
			}
			want := tc.want[i]
			if want == same {
				want = verdicts(anchor.PQC, anchor.Classical)
			}
			if got := verdicts(new(Refresher).Specialize(anchor, value)); got != want {
				t.Errorf("%s, %s metadata, %s: %q, want %q", tc.anchor, tc.stored, v.name, got, want)
			}
		}
	}
}

// verdicts is the date and the two verdicts in the words of TestSpecializeRule.
func verdicts(q *Classification, c *ClassicalAssessment) string {
	words := []string{strconv.Itoa(q.Deadline)}
	if q.NIST != nil {
		words = append(words, q.NIST.Status)
		if q.NIST.Basis != "" {
			words = append(words, q.NIST.Basis)
		}
	}
	words = append(words, "|")
	if c != nil {
		words = append(words, c.Status)
	}
	return strings.Join(words, " ")
}

// The rule compares what blocks say. A block of another dataset version whose
// metadata is whole is not one that lost its evidence, and one that lost it
// stays whatever wrote it.
func TestSpecializeAcrossDatasetVersions(t *testing.T) {
	for _, full := range []facts{x25519Facts, p384Facts, rsa1024Facts, ecbFacts, hybridFacts} {
		for _, version := range []string{"1.7.0", "1.8.0", "99.0.0"} {
			anchor := full.assessed(t)
			want := verdicts(anchor.PQC, anchor.Classical)
			anchor.PQC.DatasetVersion, anchor.Classical.DatasetVersion = version, version
			anchor.Classical.DecidedBy, anchor.Classical.Reason = "", "other words"
			if got := verdicts(new(Refresher).Specialize(anchor, facts{"operation": "sign"})); got != want {
				t.Errorf("%v of %s with an operation: %q, want %q", full, version, got, want)
			}
			anchor.Metadata = nil
			if got := verdicts(new(Refresher).Specialize(anchor, facts{"operation": "sign"})); got != want {
				t.Errorf("%v of %s without metadata, with an operation: %q, want %q", full, version, got, want)
			}
		}
	}
	// A newer dataset's years are its own, not a sign of lost evidence.
	newer := p384Facts.assessed(t)
	newer.PQC.DatasetVersion, newer.PQC.Deadline, newer.PQC.Deadlines[0].DeprecatedAfter = "99.0.0", 2026, 2026
	if got := verdicts(new(Refresher).Specialize(newer, facts{"operation": "sign"})); got != "2026 approved exact | acceptable" {
		t.Errorf("an operation on a newer dataset's years: %q", got)
	}
	// A signature name also states its hash, which is judged beside RSA.
	signed := facts{"algorithmFamily": "RSA", "keyLength": "3072"}.assessed(t)
	signed.Metadata = nil
	if _, c := new(Refresher).Specialize(signed, facts{"algorithmName": "SHA1withRSA"}); c == nil || c.Family != "SHA-1" {
		t.Errorf("SHA1withRSA on RSA-3072 without metadata: %+v, want the verdict of SHA-1", c)
	}
	// Without decided_by, the block is still what its metadata gives, so a fact
	// that contradicts it counts.
	old := rsa1024Facts.assessed(t)
	old.Classical.DatasetVersion, old.Classical.DecidedBy = "1.8.0", ""
	if got := verdicts(new(Refresher).Specialize(old, facts{"ellipticCurve": "P-256"})); got != "2028 approved inferred | unassessed" {
		t.Errorf("a curve on RSA without decided_by: %q", got)
	}
	// Dates that do not agree with each other are not evidence either.
	old = rsa1024Facts.assessed(t)
	old.PQC.NIST.Basis = schema.BasisInferred
	if got := verdicts(new(Refresher).Specialize(old, facts{"operation": "sign"})); got != "2030 disallowed exact | deprecated" {
		t.Errorf("an operation on incoherent dates: %q", got)
	}
	// Superseded dates are not evidence: the size still replaces the old one.
	old = rsa1024Facts.assessed(t)
	old.PQC = oldBlock(t, "RSA", "1.8.0")
	if got := verdicts(new(Refresher).Specialize(old, facts{"keyLength": "3072"})); got != "2028 approved exact | acceptable" {
		t.Errorf("RSA-3072 on an old block: %q", got)
	}
	if got := verdicts(new(Refresher).Specialize(old, facts{"operation": "sign"})); got != "2030 disallowed exact | deprecated" {
		t.Errorf("an operation on an old block: %q", got)
	}
}
