// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"reflect"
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
		// Another algorithm: nothing of the anchor is left.
		{"suite of another family", p384Facts, tls(tlsRSA), "RSA", schema.NISTDisallowed, exact, 2030, ""},
		{"same family named", p384Facts, facts{"algorithmFamily": "ECDSA"}, "ECDSA", schema.NISTDeprecated, inferred, 2027, "unassessed"},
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
