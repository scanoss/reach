// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"reflect"
	"testing"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
)

const (
	rsaMetadata  = `{"assetType":"algorithm","algorithmFamily":"RSAES-OAEP","algorithmName":"RSA-OAEP","materialSize":2048}`
	nistURL      = "https://csrc.nist.gov/projects/crypto-transitions/timelines"
	nistCitation = "NIST Cryptographic Algorithm Transitions, Transition Timelines (December 30, 2026) — "
	cnsaEntry    = `{"source":"CNSA 2.0","migrate_by":2030,"citation":"CNSA 2.0 — CNSA 1.0 asymmetric algorithms are deprecated for new National Security Systems equipment by 2030"}`
)

// Each finding gets the dates of its own curve or key size. The wire block is
// compared whole, since downstream consumers read it.
func TestClassifyDatesEachFinding(t *testing.T) {
	nist := func(citation, years string) string {
		return `{"source":"NIST Transition Timelines",` + years + `,"citation":"` + nistCitation + citation + `"}`
	}
	const (
		p256 = "ECDSA, ECDH and ECMQV on P-224, P-256, K-233, K-283, B-233 and B-283: deprecated now, disallowed after 2027 for new signatures and key establishment"
		rsa  = "RSA with a modulus of 2048 bits or more: deprecated after 2028, disallowed after 2032 for new signatures and key establishment"
	)
	for _, tc := range []struct {
		name     string
		metadata map[string]string
		want     string // the block without dataset_version
	}{
		{"P-256", map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"},
			`{"status":"vulnerable","family":"ECDSA","deadline":2027,"nist":{"status":"deprecated","basis":"exact","url":"` + nistURL + `"},"deadlines":[` +
				nist(p256, `"disallowed_after":2027`) + `,` + cnsaEntry + `]}`},
		{"unknown curve", map[string]string{"algorithmFamily": "ECDSA", "algorithmName": "ECDSA"},
			`{"status":"vulnerable","family":"ECDSA","deadline":2027,"nist":{"status":"deprecated","basis":"inferred","missing":["curve"],"url":"` + nistURL + `"},"deadlines":[` +
				nist(p256, `"disallowed_after":2027`) + `,` + cnsaEntry + `]}`},
		{"X25519 has no NIST date", map[string]string{"algorithmFamily": "ECDH", "algorithmName": "X25519"},
			`{"status":"vulnerable","family":"ECDH","deadline":2030,"nist":{"status":"undated"},"deadlines":[` + cnsaEntry + `]}`},
		{"RSA-2048", map[string]string{"algorithmFamily": "RSA", "algorithmName": "RSA-2048"},
			`{"status":"vulnerable","family":"RSA","deadline":2028,"nist":{"status":"approved","basis":"exact","url":"` + nistURL + `"},"deadlines":[` +
				nist(rsa, `"deprecated_after":2028,"disallowed_after":2032`) + `,` + cnsaEntry + `]}`},
		{"RSA of unknown size", map[string]string{"algorithmFamily": "RSA", "algorithmName": "RSA"},
			`{"status":"vulnerable","family":"RSA","deadline":2028,"nist":{"status":"approved","basis":"inferred","missing":["key_bits"],"url":"` + nistURL + `"},"deadlines":[` +
				nist(rsa, `"deprecated_after":2028,"disallowed_after":2032`) + `,` + cnsaEntry + `]}`},
		{"hybrid", map[string]string{"algorithmFamily": "ML-KEM", "algorithmName": "X25519MLKEM768"},
			`{"status":"hybrid","family":"X25519MLKEM768"}`},
		{"not quantum-vulnerable", map[string]string{"algorithmFamily": "SHA-2", "algorithmName": "SHA-256"},
			`{"status":"not_applicable","family":"SHA-2"}`},
	} {
		c := Classify(tc.metadata)
		if c == nil || c.DatasetVersion != pqcdataset.Version() {
			t.Errorf("%s: %+v", tc.name, c)
			continue
		}
		var got, want map[string]any
		raw, err := json.Marshal(c)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, &got); err != nil {
			t.Fatal(err)
		}
		delete(got, "dataset_version")
		if err := json.Unmarshal([]byte(tc.want), &want); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %s\nwant %s", tc.name, raw, tc.want)
		}
	}
}

// nistWord is the NIST status of a block, empty when it has none.
func nistWord(c *Classification) string {
	if c.NIST == nil {
		return ""
	}
	return c.NIST.Status
}

func TestClassifyP384(t *testing.T) {
	c := Classify(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"})
	if c == nil || c.Deadline != 2028 || c.NIST == nil || c.NIST.Status != schema.NISTApproved || c.NIST.Basis != schema.BasisExact ||
		c.Deadlines[0].DeprecatedAfter != 2028 || c.Deadlines[0].DisallowedAfter != 2032 {
		t.Errorf("P-384 = %+v", c)
	}
}

// What NIST disallows already has no NIST year, and the year left is CNSA's.
func TestClassifyAlreadyDisallowed(t *testing.T) {
	c := Classify(map[string]string{"assetType": "protocol", "protocolType": "tls", "algorithmName": "TLS_RSA_WITH_AES_128_GCM_SHA256"})
	if c == nil || c.NIST == nil || c.NIST.Status != schema.NISTDisallowed || c.NIST.Basis != schema.BasisExact || c.NIST.URL != nistURL || c.Deadline != 2030 || len(c.Deadlines) != 2 {
		t.Fatalf("static RSA suite = %+v", c)
	}
	nist := c.Deadlines[0]
	if nist.Source != pqcdataset.SourceNISTTransitions || nist.Citation == "" ||
		nist.DeprecatedAfter != 0 || nist.DisallowedAfter != 0 {
		t.Errorf("NIST entry = %+v, want disallowed with no year", nist)
	}
}

// The schema's constants are the dataset's own words.
func TestNISTStatusIsTheDatasetVocabulary(t *testing.T) {
	for got, want := range map[string]pqcdataset.Outcome{
		schema.NISTApproved: pqcdataset.Approved, schema.NISTDeprecated: pqcdataset.Deprecated, schema.NISTDisallowed: pqcdataset.Disallowed,
	} {
		if got != string(want) {
			t.Errorf("%q != %q", got, want)
		}
	}
}

// x25519 and secp256r1 are both ECDH: each group keeps its own dates.
func TestClassifyTLSGroups(t *testing.T) {
	for _, tc := range []struct {
		groups         []string
		status, family string
		nist           string
		deadline       int
	}{
		{[]string{"X25519MLKEM768", "x25519"}, "vulnerable", "ECDH", schema.NISTUndated, 2030},
		{[]string{"X25519MLKEM768", "x25519", "secp384r1", "secp256r1"}, "vulnerable", "ECDH", schema.NISTDeprecated, 2027},
		{[]string{"secp384r1"}, "vulnerable", "ECDH", schema.NISTApproved, 2028},
		{[]string{"ffdhe2048", "x25519"}, "vulnerable", "DH", schema.NISTApproved, 2028},
		{[]string{"X25519MLKEM768", "SecP256r1MLKEM768"}, "hybrid", "X25519MLKEM768", "", 0},
	} {
		c := ClassifyTLSGroups(tc.groups)
		if c == nil || c.Status != tc.status || c.Family != tc.family || nistWord(c) != tc.nist || c.Deadline != tc.deadline {
			t.Errorf("%v = %+v", tc.groups, c)
			continue
		}
		if c.NIST != nil && c.NIST.Basis == schema.BasisInferred {
			t.Errorf("%v: inferred though every group names its curve: %+v", tc.groups, c.NIST)
		}
	}
	if c := ClassifyTLSGroups([]string{"no-such-group"}); c != nil {
		t.Errorf("unknown group = %+v", c)
	}
}

const tlsNoAlgorithm = `{"assetType":"protocol","protocolType":"tls"}`

// A stored TLS finding classified from its library's defaults names no
// algorithm, so its dates come from the library's groups again.
func TestCurrentInLibraryRecomputesTLSDefaults(t *testing.T) {
	mined := &Classification{Status: "vulnerable", Family: "ECDH", Deadline: 2030, DatasetVersion: "1.8.0"}
	dep := &Dependency{Module: "org.bouncycastle:bctls-jdk18on", Version: "1.78", Purl: "pkg:maven/org.bouncycastle/bctls-jdk18on"}
	if _, ok := pqcdataset.DefaultLibraries().DefaultTLSGroups(dep.Purl, dep.Version); !ok {
		t.Fatal("fixture: the dataset does not know the library's defaults")
	}
	for name, got := range map[string]*Classification{
		"own purl":   CurrentInLibrary(mined, json.RawMessage(tlsNoAlgorithm), dep.Purl+"@1.78", nil),
		"dependency": CurrentInLibrary(mined, json.RawMessage(tlsNoAlgorithm), "", dep),
	} {
		if got == nil || got.Family != "ECDH" || got.Deadline != 2027 || nistWord(got) != schema.NISTDeprecated {
			t.Errorf("%s: %+v, want the dates of secp256r1", name, got)
		}
	}
	if got := CurrentInLibrary(nil, json.RawMessage(tlsNoAlgorithm), "", dep); got != nil {
		t.Errorf("a finding mined without a block got one: %+v", got)
	}
	if got := CurrentInLibrary(mined, json.RawMessage(tlsNoAlgorithm), "", nil); got != nil {
		t.Errorf("no library: %+v, want none", got)
	}
}

// A block written with the current dataset version but with the family's dates,
// by a producer that still asks for those, is dated again. The stored bytes of
// an older producer are read as they are.
func TestCurrentReplacesFamilyDates(t *testing.T) {
	stored := func(version, family string) *Classification {
		var c Classification
		if err := json.Unmarshal([]byte(`{"status":"vulnerable","family":"`+family+`","deadline":2030,"deadlines":[`+
			`{"source":"NIST IR 8547","deprecated_after":2030,"disallowed_after":2035,"citation":"NIST IR 8547"}],"dataset_version":"`+version+`"}`), &c); err != nil {
			t.Fatal(err)
		}
		return &c
	}
	p256 := json.RawMessage(`{"algorithmFamily":"ECDSA","ellipticCurve":"P-256"}`)
	for _, version := range []string{"1.8.0", pqcdataset.Version(), "99.0.0"} {
		if got := Current(stored(version, "ECDSA"), p256); got == nil || got.Deadline != 2027 || nistWord(got) != schema.NISTDeprecated {
			t.Errorf("version %s: %+v, want the P-256 dates", version, got)
		}
	}
	// A newer dataset that read another family keeps its verdict, which does
	// not pass for a certain date: it has no nist object.
	for _, metadata := range []json.RawMessage{p256, json.RawMessage(`not json`)} {
		mined := stored("99.0.0", "Other")
		if got := Current(mined, metadata); got != mined || got.NIST != nil {
			t.Errorf("newer verdict replaced by %+v", got)
		}
	}
	dated := Classify(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"})
	if got := Current(dated, p256); got != dated {
		t.Errorf("a current block was recomputed: %+v", got)
	}
}

// The priority dates a finding by its asset and keeps its level and rule.
func TestPriorityLevelsDoNotChange(t *testing.T) {
	for _, metadata := range []map[string]string{
		{"algorithmFamily": "EdDSA", "algorithmPrimitive": "signature", "operation": "sign"},
		{"algorithmFamily": "ECDH", "algorithmPrimitive": "key-agree"},
		{"algorithmFamily": "RSA", "algorithmPrimitive": "pke", "operation": "keygen"},
		{"algorithmFamily": "RSA", "algorithmPrimitive": "pke", "operation": "encrypt"},
		{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256", "algorithmPrimitive": "signature"},
		{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"},
		{"algorithmName": "X25519"},
		{"assetType": "protocol", "protocolType": "tls", "algorithmName": "TLS_RSA_WITH_AES_128_GCM_SHA256"},
	} {
		asset, ok := pqcdataset.AssetFromMetadata(metadata)
		c := Classify(metadata)
		if !ok || c == nil {
			t.Fatalf("%v: not classified", metadata)
		}
		for _, r := range []pqcdataset.Reachability{
			pqcdataset.ReachabilityReachable, pqcdataset.ReachabilityUnreachable, pqcdataset.ReachabilityUnknown, pqcdataset.ReachabilityConfigured,
		} {
			f := pqcdataset.Finding{
				Status: pqcdataset.Status(c.Status), Family: c.Family, Primitive: metadata["algorithmPrimitive"],
				Operation: metadata["operation"], AssetType: metadata["assetType"], Source: "direct",
			}
			m, _ := pqcdataset.MigrationPath(f, pqcdataset.DefaultLibraries())
			before, ok := pqcdataset.MigrationPriority(f, m, r)
			f.Asset = &asset
			after, okAfter := pqcdataset.MigrationPriority(f, m, r)
			if !ok || !okAfter || before.Level != after.Level || before.Rule != after.Rule {
				t.Errorf("%v %s: %+v became %+v", metadata, r, before, after)
			}
			if after.DeadlineYear != c.Deadline || after.AlreadyDisallowed != (nistWord(c) == schema.NISTDisallowed) {
				t.Errorf("%v: priority %+v does not match the block %+v", metadata, after, c)
			}
		}
	}
}

func BenchmarkCurrent(b *testing.B) {
	for name, metadata := range map[string]string{
		"ECDSA-P256": `{"assetType":"algorithm","algorithmFamily":"ECDSA","algorithmName":"ECDSA","ellipticCurve":"P-256","algorithmPrimitive":"signature"}`,
		"RSA":        `{"assetType":"algorithm","algorithmFamily":"RSA","algorithmName":"RSA-2048","keyLength":"2048"}`,
		"SHA-256":    `{"assetType":"algorithm","algorithmFamily":"SHA-2","algorithmName":"SHA-256","algorithmPrimitive":"hash"}`,
		"TLS suite":  `{"assetType":"protocol","protocolType":"tls","algorithmName":"TLS_RSA_WITH_AES_128_GCM_SHA256"}`,
	} {
		b.Run(name, func(b *testing.B) {
			for b.Loop() {
				Current(nil, json.RawMessage(metadata))
			}
		})
	}
}

func TestCurrentKeepsCurrentOrNewerMinedClassification(t *testing.T) {
	for _, version := range []string{pqcdataset.Version(), "99.0.0"} {
		mined := &Classification{Status: "mined", DatasetVersion: version}
		if got := Current(mined, json.RawMessage(rsaMetadata)); got != mined {
			t.Errorf("version %s: mined classification replaced by %+v", version, got)
		}
	}
}

func TestCurrentRecomputesOlderMinedClassification(t *testing.T) {
	for _, version := range []string{"0.9.0", "", "not-a-version"} {
		mined := &Classification{Status: "unassessed", DatasetVersion: version}
		if got := Current(mined, json.RawMessage(rsaMetadata)); got == nil || got.Status != "vulnerable" || got.DatasetVersion != pqcdataset.Version() {
			t.Errorf("version %q: not recomputed: %+v", version, got)
		}
	}
}

// A hybrid KEM mined as safe under dataset 1.0.0, which read its ML-KEM family first.
func TestCurrentRecomputesAHybridKEMMinedAsSafe(t *testing.T) {
	metadata := json.RawMessage(`{"assetType":"algorithm","algorithmFamily":"ML-KEM","algorithmName":"X25519MLKEM768","classicalAlgorithm":"X25519"}`)
	mined := &Classification{Status: "safe", Family: "ML-KEM", DatasetVersion: "1.0.0"}
	got := Current(mined, metadata)
	if got == nil || got.Status != "hybrid" || got.Family != "X25519MLKEM768" || got.DatasetVersion != pqcdataset.Version() {
		t.Errorf("hybrid KEM = %+v", got)
	}
}

func TestCurrentWithoutAlgorithm(t *testing.T) {
	if c := Current(nil, json.RawMessage(`{"assetType":"protocol","protocolType":"tls"}`)); c != nil {
		t.Errorf("a protocol naming no algorithm was classified: %+v", c)
	}
	if c := Current(nil, json.RawMessage(`not json`)); c != nil {
		t.Errorf("malformed metadata was classified: %+v", c)
	}
	if c := Current(nil, json.RawMessage(`{"algorithmFamily":"Kupyna"}`)); c == nil || c.Status != "unassessed" || c.Family != "" {
		t.Errorf("unknown algorithm = %+v", c)
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"1.0.0", "1.0.0", 0},
		{"1.0.0", "1.1.0", -1},
		{"1.10.0", "1.9.0", 1},
		{"2.0.0", "1.99.99", 1},
		{"bad", "1.0.0", -1},
		{"1.0.0", "bad", 1},
		{"1.0", "1.0.0", -1},
	} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("compareVersions(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}
