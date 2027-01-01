// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cryptoreach

import (
	"encoding/json"
	"errors"
	"reflect"
	"testing"

	"github.com/scanoss/reach/cryptoreach/conditioned"
	"github.com/scanoss/reach/cryptoreach/pqc"
	"github.com/scanoss/reach/cryptoreach/schema"
	gf "github.com/scanoss/reach/graphfrag"
)

const (
	oldECDH = `"pqc":{"status":"vulnerable","family":"ECDH","deadline":2030,"deadlines":[` +
		`{"source":"NIST IR 8547","deprecated_after":2030,"disallowed_after":2035,"citation":"x"},` +
		`{"source":"Other","migrate_by":2026,"citation":"y"}],"dataset_version":"1.8.0"}`
	tlsLibrary = `"dependency_info":{"module":"org.bouncycastle:bctls-jdk18on","version":"1.78","purl":"pkg:maven/org.bouncycastle/bctls-jdk18on@1.78"}`
)

// Both ways to serve a report give a finding the same blocks.
func TestRenderedAndStoredFindingsAgree(t *testing.T) {
	findings := []byte(`{"version":"1.12","findings":[{"language":"java","file_path":"A.java","cryptographic_assets":[
		{"finding_id":"defaults","metadata":{"assetType":"protocol","protocolType":"tls"},` + tlsLibrary + `,` + oldECDH + `},
		{"finding_id":"no-block","metadata":{"assetType":"protocol","protocolType":"tls"},` + tlsLibrary + `},
		{"finding_id":"kept","metadata":{},` + oldECDH + `,"classical":{"status":"broken","family":"MD5","dataset_version":"1.0.0"}},
		{"finding_id":"newer","metadata":{"algorithmFamily":"RSA"},"pqc":{"status":"safe","family":"New","dataset_version":"99.0.0"}},
		{"finding_id":"bad-nist","metadata":{"algorithmFamily":"ECDSA"},"pqc":{"status":"vulnerable","family":"ECDSA","nist":{"missing":"curve"},"dataset_version":"1.9.0"}},
		{"finding_id":"new","metadata":{"algorithmFamily":"ECDSA","ellipticCurve":"P-384"}}]}]}`)
	stored, err := DecodeStoredReport(findings, "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	rendered, _, err := ComponentBlock(ComponentInput{Findings: findings})
	if err != nil {
		t.Fatalf("ComponentBlock: %v", err)
	}
	classified := map[string]string{"defaults": "vulnerable", "no-block": "", "kept": "vulnerable", "newer": "safe", "bad-nist": "vulnerable", "new": "vulnerable"}
	for i, a := range stored.Findings[0].CryptographicAssets {
		b := rendered.Findings[0].CryptographicAssets[i]
		if !reflect.DeepEqual(a.PQC, b.PQC) || !reflect.DeepEqual(a.Classical, b.Classical) {
			t.Errorf("%s: stored %+v %+v, rendered %+v %+v", a.FindingID, a.PQC, a.Classical, b.PQC, b.Classical)
		}
		status := ""
		if a.PQC != nil {
			status = a.PQC.Status
		}
		if status != classified[a.FindingID] {
			t.Errorf("%s: status %q, want %q", a.FindingID, status, classified[a.FindingID])
		}
	}
}

// A malformed optional nist object does not make the report unreadable.
func TestMalformedNISTDoesNotHideTheReport(t *testing.T) {
	for _, nist := range []string{`true`, `"x"`, `[]`, `{"status":1}`, `{"missing":"curve"}`, `null`} {
		report := `{"version":"1.12","findings":[{"file_path":"A.java","cryptographic_assets":[
			{"finding_id":"a","metadata":{"algorithmFamily":"ECDSA"},"pqc":{"status":"vulnerable","family":"ECDSA","nist":` + nist + `,"dataset_version":"1.9.0"}},
			{"finding_id":"b","metadata":{"algorithmFamily":"RSA"}}]}]}`
		stored, err := DecodeStoredReport([]byte(report), "")
		if err != nil || stored.Count != 2 {
			t.Errorf("nist %s: %d findings, %v", nist, stored.Count, err)
			continue
		}
		if c := stored.Findings[0].CryptographicAssets[0].PQC; c == nil || c.NIST == nil || c.NIST.Status != "deprecated" {
			t.Errorf("nist %s: %+v, want it computed again", nist, c)
		}
	}
}

// A 1.12 report can carry nist: reach 0.90.0 had the field before the format
// moved to 1.13. Its block is served as stored, and a newer format is refused.
func TestStoredNISTIsKeptInEveryReadableFormat(t *testing.T) {
	block := pqc.Classify(map[string]string{"algorithmFamily": "ECDSA"})
	block.NIST.URL = "https://example.com/stored" // computing it again would lose this
	stored, err := json.Marshal(block)
	if err != nil {
		t.Fatal(err)
	}
	report := func(version string) []byte {
		return []byte(`{"version":"` + version + `","findings":[{"file_path":"A.java","cryptographic_assets":[
			{"finding_id":"a","metadata":{"algorithmFamily":"ECDSA"},"pqc":` + string(stored) + `}]}]}`)
	}
	for _, version := range []string{"1.12", FindingsSchemaVersion} {
		got, err := DecodeStoredReport(report(version), "")
		if err != nil {
			t.Errorf("format %s: %v", version, err)
			continue
		}
		if c := got.Findings[0].CryptographicAssets[0].PQC; got.Schema != version || !reflect.DeepEqual(c, block) {
			t.Errorf("format %s: served as %s with %+v, want the stored block", version, got.Schema, c)
		}
	}
	var unsupported *ErrUnsupportedSchema
	if _, err := DecodeStoredReport(report(nextSchema(FindingsSchemaVersion)), ""); !errors.As(err, &unsupported) {
		t.Errorf("newer format: error = %v, want *ErrUnsupportedSchema", err)
	}
}

// A conditioned finding is assessed from what its rule states. Nothing of the
// anchor's metadata or blocks reaches it.
func TestConditionedFindingIsAssessedAlone(t *testing.T) {
	type facts = map[string]string
	anchors := []facts{
		{"algorithmName": "SHA1withRSA", "keyLength": "1024", "algorithmPadding": "PKCS1v15"},
		{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"}, {"algorithmFamily": "AES", "algorithmMode": "ECB"}, {},
	}
	for _, tc := range []struct {
		value     facts
		family    string // empty for no blocks
		deadline  int
		nist      schema.PQCNISTStatus
		classical string
	}{
		{facts{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"}, "ECDSA", 2028, schema.PQCNISTStatus{Status: "approved", Basis: "exact"}, "acceptable"},
		{facts{"algorithmFamily": "ECDSA"}, "ECDSA", 2027, schema.PQCNISTStatus{Status: "deprecated", Basis: "inferred", Missing: []string{"curve"}}, "unassessed"},
		{facts{"algorithmFamily": "RSA", "keyLength": "3072"}, "RSA", 2028, schema.PQCNISTStatus{Status: "approved", Basis: "exact"}, "acceptable"},
		{value: facts{"operation": "sign"}},
		{value: facts{"assetType": "protocol", "protocolType": "tls"}},
	} {
		for _, anchor := range anchors {
			metadata, err := json.Marshal(anchor)
			if err != nil {
				t.Fatal(err)
			}
			var spec conditioned.ClosureSpecialization
			spec.Rule, spec.Metadata = &conditioned.Rule{ID: "r"}, tc.value
			got := specializedAsset(&Fragment{}, "A.java", &CryptographicAssetDTO{
				Metadata: metadata, PURL: "pkg:maven/org.bouncycastle/bctls-jdk18on@1.78",
				PQC: pqc.Classify(anchor), Classical: pqc.ClassifyClassical(anchor),
			}, conditioned.Expansion{Anchor: &conditioned.Anchor{Operation: &gf.CryptoOperation{}}}, spec)
			if tc.family == "" {
				if got.PQC != nil || got.Classical != nil {
					t.Errorf("%v on %v: %+v %+v, want no block", tc.value, anchor, got.PQC, got.Classical)
				}
				continue
			}
			if got.PQC == nil || got.PQC.NIST == nil || got.Classical == nil {
				t.Errorf("%v on %v: %+v %+v, want both blocks", tc.value, anchor, got.PQC, got.Classical)
				continue
			}
			nist := *got.PQC.NIST
			nist.URL = ""
			if got.PQC.Family != tc.family || got.PQC.Deadline != tc.deadline || !reflect.DeepEqual(nist, tc.nist) || got.Classical.Status != tc.classical {
				t.Errorf("%v on %v: %+v %+v %+v, want %+v", tc.value, anchor, got.PQC, nist, got.Classical, tc)
			}
		}
	}
}
