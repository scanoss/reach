// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"slices"
	"testing"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"
)

const (
	md5Metadata          = `{"assetType":"algorithm","algorithmFamily":"MD5","algorithmName":"MD5","algorithmPrimitive":"hash"}`
	rsaNoSizeMetadata    = `{"assetType":"algorithm","algorithmFamily":"RSA","algorithmName":"RSA"}`
	rsaKeyLengthMetadata = `{"assetType":"algorithm","algorithmFamily":"RSA","algorithmName":"RSA","keyLength":"3072"}`
)

func TestCurrentClassicalMD5IsBrokenWithCitations(t *testing.T) {
	c := CurrentClassical(nil, json.RawMessage(md5Metadata))
	if c == nil || c.Status != "broken" || c.Family != "MD5" || c.Reason == "" || c.DatasetVersion != pqcdataset.Version() {
		t.Fatalf("MD5 = %+v", c)
	}
	if len(c.Citations) == 0 {
		t.Fatal("broken MD5 carries no citations")
	}
	for _, cite := range c.Citations {
		if cite.Document == "" {
			t.Errorf("citation without a document: %+v", cite)
		}
	}
}

func TestCurrentClassicalRSAWithoutKeySizeIsUnassessed(t *testing.T) {
	c := CurrentClassical(nil, json.RawMessage(rsaNoSizeMetadata))
	if c == nil || c.Status != "unassessed" || !slices.Contains(c.Missing, "key_bits") {
		t.Fatalf("RSA without a key size = %+v, want unassessed with key_bits missing", c)
	}
	sized := CurrentClassical(nil, json.RawMessage(rsaKeyLengthMetadata))
	if sized == nil || sized.Status != "acceptable" || slices.Contains(sized.Missing, "key_bits") {
		t.Fatalf("RSA-3072 = %+v, want acceptable", sized)
	}
}

func TestCurrentClassicalKeepsCurrentOrNewerMined(t *testing.T) {
	for _, version := range []string{pqcdataset.Version(), "99.0.0"} {
		mined := &ClassicalAssessment{Status: "mined", DatasetVersion: version}
		if got := CurrentClassical(mined, json.RawMessage(md5Metadata)); got != mined {
			t.Errorf("version %s: mined assessment replaced by %+v", version, got)
		}
	}
}

func TestCurrentClassicalRecomputesOlderMined(t *testing.T) {
	for _, version := range []string{"0.9.0", "", "not-a-version"} {
		mined := &ClassicalAssessment{Status: "acceptable", DatasetVersion: version}
		if got := CurrentClassical(mined, json.RawMessage(md5Metadata)); got == nil || got.Status != "broken" {
			t.Errorf("version %q: got %+v, want a recomputed broken assessment", version, got)
		}
	}
}

func TestCurrentClassicalNamesNoAlgorithm(t *testing.T) {
	for _, metadata := range []string{`{"provider":"BC"}`, `not json`, `null`} {
		if got := CurrentClassical(nil, json.RawMessage(metadata)); got != nil {
			t.Errorf("%s: got %+v, want nil", metadata, got)
		}
	}
}

func TestClassicalDecidedBy(t *testing.T) {
	for _, tc := range []struct{ metadata, status, decidedBy string }{
		{md5Metadata, "broken", "MD5"},
		{`{"protocolType":"tls","algorithmName":"TLSv1"}`, "deprecated", "TLS 1.0"},
		{`{"protocolType":"tls","algorithmName":"TLS_RSA_WITH_AES_128_GCM_SHA256"}`, "deprecated", "static-rsa"},
	} {
		c := CurrentClassical(nil, json.RawMessage(tc.metadata))
		if c == nil || c.Status != tc.status || c.DecidedBy != tc.decidedBy {
			t.Errorf("%s = %+v, want %s decided by %q", tc.metadata, c, tc.status, tc.decidedBy)
		}
	}
}
