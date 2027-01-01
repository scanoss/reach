// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cryptoreach

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scanoss/reach/cryptoreach/conditioned"
	"github.com/scanoss/reach/cryptoreach/pqc"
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

// A conditioned value that states no algorithm keeps its anchor's verdict; one
// that states an algorithm is classified by it.
func TestConditionedFindingKeepsTheClassification(t *testing.T) {
	anchor := &CryptographicAssetDTO{
		Metadata:       json.RawMessage(`{"assetType":"protocol","protocolType":"tls"}`),
		PQC:            pqc.ClassifyTLSGroups([]string{"x25519", "secp256r1"}),
		DependencyInfo: &DependencyInfoDTO{Module: "org.bouncycastle:bctls-jdk18on", Version: "1.78", PURL: "pkg:maven/org.bouncycastle/bctls-jdk18on@1.78"},
	}
	specialize := func(anchor *CryptographicAssetDTO, metadata map[string]string) *pqc.Classification {
		var spec conditioned.ClosureSpecialization
		spec.Rule, spec.Metadata = &conditioned.Rule{ID: "r"}, metadata
		return specializedAsset(&Fragment{}, "A.java", anchor, conditioned.Expansion{Anchor: &conditioned.Anchor{Operation: &gf.CryptoOperation{}}}, spec).PQC
	}
	tls := map[string]string{"assetType": "protocol", "protocolType": "tls", "protocolVersion": "1.3"}
	if got := specialize(anchor, tls); !reflect.DeepEqual(got, anchor.PQC) {
		t.Errorf("TLS defaults: %+v, want %+v", got, anchor.PQC)
	}
	tls["protocolCipherSuites"] = "TLS_RSA_WITH_AES_128_CBC_SHA"
	if got := specialize(anchor, tls); got == nil || got.Family != "RSA" {
		t.Errorf("stated suite: %+v, want RSA", got)
	}
	if got := specialize(anchor, map[string]string{"ellipticCurve": "P-384"}); got == nil || got.NIST == nil || got.NIST.Basis != "inferred" {
		t.Errorf("curve alone: %+v, want an inferred date", got)
	}
	x25519 := map[string]string{"algorithmName": "X25519"}
	named := &CryptographicAssetDTO{
		Metadata: json.RawMessage(`{"algorithmName":"X25519"}`), PURL: "pkg:maven/org.bouncycastle/bctls-jdk18on@1.78",
		PQC: pqc.Classify(x25519), Classical: pqc.ClassifyClassical(x25519),
	}
	for _, value := range []map[string]string{{"assetType": "protocol", "protocolType": "tls"}, {"operation": "derive"}} {
		if got := specialize(named, value); !reflect.DeepEqual(got, named.PQC) {
			t.Errorf("X25519 with %v: %+v, want it undated", value, got)
		}
	}
	if got := specialize(&CryptographicAssetDTO{}, map[string]string{"assetType": "protocol", "protocolType": "tls"}); got != nil {
		t.Errorf("no anchor block: %+v, want none", got)
	}
}
