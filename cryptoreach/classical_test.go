// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cryptoreach

import (
	"encoding/json"
	"slices"
	"testing"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
)

// classicalFindings holds an MD5 digest, an RSA key with no size and an asset
// naming no algorithm. The MD5 asset carries a classical block an older
// dataset mined, which the served block must not trust.
const classicalFindings = `{"version":"1.11","findings":[{"language":"java","file_path":"Digest.java","cryptographic_assets":[
	{"finding_id":"f-md5","match":"MessageDigest.getInstance(\"MD5\")","source":"direct","start_line":1,"end_line":1,
	 "metadata":{"assetType":"algorithm","algorithmFamily":"MD5","algorithmName":"MD5","algorithmPrimitive":"hash"},
	 "classical":{"status":"acceptable","dataset_version":"0.1.0"}},
	{"finding_id":"f-rsa","match":"KeyPairGenerator.getInstance(\"RSA\")","source":"direct","start_line":2,"end_line":2,
	 "metadata":{"assetType":"algorithm","algorithmFamily":"RSA","algorithmName":"RSA"}},
	{"finding_id":"f-tls","match":"tls()","source":"direct","start_line":3,"end_line":3,
	 "metadata":{"assetType":"protocol","protocolType":"tls"}}]}]}`

// Every served path gives a finding its classical security beside its PQC
// block: MD5 is broken with the sources that say so, an RSA key the scan could
// not size is unassessed with key_bits missing, and an asset naming no
// algorithm gets no block.
func TestServedFindingsCarryClassical(t *testing.T) {
	stored, err := DecodeStoredReport([]byte(classicalFindings), "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	block, _, err := ComponentBlock(ComponentInput{Purl: "pkg:maven/example/digest", Version: "1.0.0", Findings: []byte(classicalFindings)})
	if err != nil {
		t.Fatalf("ComponentBlock: %v", err)
	}
	for name, assets := range map[string][]*CryptographicAssetDTO{
		"stored":   stored.Findings[0].CryptographicAssets,
		"rendered": block.Findings[0].CryptographicAssets,
	} {
		if len(assets) != 3 {
			t.Fatalf("%s: %d assets, want 3", name, len(assets))
		}
		md5 := assets[0].Classical
		if md5 == nil || md5.Status != "broken" || md5.Family != "MD5" || len(md5.Citations) == 0 ||
			md5.Citations[0].Document == "" || md5.DatasetVersion != pqcdataset.Version() {
			t.Errorf("%s: MD5 classical = %+v, want broken with citations", name, md5)
		}
		if p := assets[0].PQC; p == nil || p.Status != "not_applicable" {
			t.Errorf("%s: MD5 pqc = %+v, want not_applicable beside classical", name, p)
		}
		if rsa := assets[1].Classical; rsa == nil || rsa.Status != "unassessed" || !slices.Contains(rsa.Missing, "key_bits") {
			t.Errorf("%s: RSA classical = %+v, want unassessed with key_bits missing", name, rsa)
		}
		if c := assets[2].Classical; c != nil {
			t.Errorf("%s: an asset naming no algorithm was assessed: %+v", name, c)
		}

		raw, err := json.Marshal(assets[0])
		if err != nil {
			t.Fatalf("%s: marshal: %v", name, err)
		}
		var wire struct {
			Classical struct {
				Status    string `json:"status"`
				Citations []struct {
					Document string `json:"document"`
				} `json:"citations"`
				DatasetVersion string `json:"dataset_version"`
			} `json:"classical"`
		}
		if err := json.Unmarshal(raw, &wire); err != nil {
			t.Fatalf("%s: unmarshal: %v", name, err)
		}
		if wire.Classical.Status != "broken" || len(wire.Classical.Citations) == 0 || wire.Classical.DatasetVersion == "" {
			t.Errorf("%s: wire = %s, want a classical block", name, raw)
		}
	}
}

// A stored block mined by the API's dataset version or a newer one is served
// as mined.
func TestStoredReportKeepsCurrentClassical(t *testing.T) {
	findings := `{"version":"1.11","findings":[{"language":"java","file_path":"Digest.java","cryptographic_assets":[
		{"finding_id":"f-md5","match":"md5()","source":"direct","start_line":1,"end_line":1,
		 "metadata":{"assetType":"algorithm","algorithmFamily":"MD5","algorithmName":"MD5"},
		 "classical":{"status":"mined","dataset_version":"99.0.0"}}]}]}`
	stored, err := DecodeStoredReport([]byte(findings), "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	if c := stored.Findings[0].CryptographicAssets[0].Classical; c == nil || c.Status != "mined" {
		t.Errorf("classical = %+v, want the newer mined block", c)
	}
}

// A report stored with the family's superseded dates is served with the dates
// of each finding, without mining it again.
func TestStoredReportDatesEachFinding(t *testing.T) {
	old := `"pqc":{"status":"vulnerable","family":"ECDSA","deadline":2030,"deadlines":[{"source":"NIST IR 8547","deprecated_after":2030,"disallowed_after":2035,"citation":"x"}],"dataset_version":"1.8.0"}`
	findings := `{"version":"1.12","findings":[{"language":"java","file_path":"A.java","cryptographic_assets":[
		{"finding_id":"f-256","match":"a","source":"direct","start_line":1,"end_line":1,
		 "metadata":{"assetType":"algorithm","algorithmFamily":"ECDSA","ellipticCurve":"P-256"},` + old + `},
		{"finding_id":"f-384","match":"b","source":"direct","start_line":2,"end_line":2,
		 "metadata":{"assetType":"algorithm","algorithmFamily":"ECDSA","ellipticCurve":"P-384"},` + old + `},
		{"finding_id":"f-tls","match":"c","source":"dependency","start_line":3,"end_line":3,
		 "dependency_info":{"module":"org.bouncycastle:bctls-jdk18on","version":"1.78","purl":"pkg:maven/org.bouncycastle/bctls-jdk18on@1.78"},
		 "metadata":{"assetType":"protocol","protocolType":"tls"},` + old + `}]}]}`
	stored, err := DecodeStoredReport([]byte(findings), "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	for i, want := range []struct {
		nist     string
		deadline int
	}{{"deprecated", 2027}, {"approved", 2028}, {"deprecated", 2027}} {
		asset := stored.Findings[0].CryptographicAssets[i]
		if c := asset.PQC; c == nil || c.NIST == nil || c.NIST.Status != want.nist || c.NIST.Basis != "exact" || c.Deadline != want.deadline {
			t.Errorf("%s: pqc = %+v, want %+v", asset.FindingID, c, want)
		}
	}
}

func TestStoredReportFillsDecidedBy(t *testing.T) {
	v := pqcdataset.Version()
	findings := `{"version":"1.12","findings":[{"language":"go","file_path":"tls.go","cryptographic_assets":[
		{"finding_id":"f-tls","match":"tls.VersionTLS10","source":"direct","start_line":1,"end_line":1,
		 "metadata":{"protocolType":"tls","algorithmName":"TLSv1"},
		 "classical":{"status":"deprecated","dataset_version":"` + v + `"}},
		{"finding_id":"f-md5","match":"md5.New()","source":"direct","start_line":2,"end_line":2,
		 "metadata":{"assetType":"algorithm","algorithmFamily":"MD5","algorithmName":"MD5"},
		 "classical":{"status":"acceptable","family":"MD5","dataset_version":"` + v + `"}}]}]}`
	stored, err := DecodeStoredReport([]byte(findings), "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	assets := stored.Findings[0].CryptographicAssets
	if c := assets[0].Classical; c == nil || c.Status != "deprecated" || c.DecidedBy != "TLS 1.0" {
		t.Errorf("TLSv1 classical = %+v, want deprecated decided by TLS 1.0", c)
	}
	if c := assets[1].Classical; c == nil || c.Status != "acceptable" || c.DecidedBy != "" {
		t.Errorf("MD5 classical = %+v, want the mined block kept as is when it disagrees", c)
	}
}

// A newer dataset version than this one keeps the block from being refilled.
func TestStoredReportKeepsWrittenDecidedBy(t *testing.T) {
	v := "99.0.0"
	report := schema.InterimReport{Version: "1.12", Findings: []schema.Finding{{
		Language: "go", FilePath: "tls.go",
		CryptographicAssets: []schema.CryptographicAsset{{
			FindingID: "f-null", Match: "NULL-SHA", Source: "direct", StartLine: 1, EndLine: 1,
			Metadata:  map[string]string{"protocolType": "tls", "algorithmName": "NULL-SHA"},
			Classical: &schema.ClassicalAssessment{Status: "broken", DecidedBy: "null-cipher", DatasetVersion: v},
		}},
	}}}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatal(err)
	}
	stored, err := DecodeStoredReport(data, "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	if c := stored.Findings[0].CryptographicAssets[0].Classical; c == nil || c.DecidedBy != "null-cipher" {
		t.Errorf("classical = %+v, want the written decided_by served", c)
	}
}
