// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package schema_test

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/scanoss/reach/paramcondition"

	"github.com/scanoss/reach/cryptoreach/schema"
)

func TestInterimReportPublicContract(t *testing.T) {
	report := schema.InterimReport{
		Version: "1.6",
		Tool:    schema.ToolInfo{Name: "crypto-finder", Version: "0.1.0"},
		Findings: []schema.Finding{{
			FilePath: "src/crypto.go",
			Language: "go",
			CryptographicAssets: []schema.CryptographicAsset{{
				StartLine: 1,
				EndLine:   1,
				Match:     "cipher.NewGCM(block)",
				Rules: []schema.RuleInfo{{
					ID: "go.crypto.aes", Message: "AES", Severity: "INFO", Version: "v1",
				}},
				Status:   "pending",
				Metadata: map[string]string{"assetType": "algorithm"},
				Source:   "direct",
				PURL:     "pkg:golang/example.com/crypto",
			}},
		}},
	}

	data, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	if got["version"] != "1.6" || got["tool"] == nil || got["rules"] == nil || got["findings"] == nil {
		t.Fatalf("required report fields missing: %s", data)
	}

	asset := got["findings"].([]any)[0].(map[string]any)["cryptographic_assets"].([]any)[0].(map[string]any)
	for _, key := range []string{"start_col", "end_col", "parameter_conditions", "oid", "finding_id", "occurrence_key", "dependency_info", "pqc"} {
		if _, ok := asset[key]; ok {
			t.Errorf("optional field %q present in %s", key, data)
		}
	}
	if asset["source"] != "direct" {
		t.Errorf("source = %v, want direct", asset["source"])
	}
	if asset["purl"] != "pkg:golang/example.com/crypto" {
		t.Errorf("purl = %v, want direct package URL", asset["purl"])
	}
	if _, ok := asset["terminal_start_col"]; ok {
		t.Errorf("internal field leaked in %s", data)
	}

	if schema.InterimFormatVersion != "1.13" {
		t.Errorf("InterimFormatVersion = %q, want 1.13", schema.InterimFormatVersion)
	}
}

func TestCryptographicAssetLegacyRuleCompatibility(t *testing.T) {
	var legacy schema.CryptographicAsset
	if err := json.Unmarshal([]byte(`{"rule":{"id":"legacy","message":"Legacy","severity":"WARNING"}}`), &legacy); err != nil {
		t.Fatalf("Unmarshal legacy asset: %v", err)
	}
	if len(legacy.Rules) != 1 || legacy.Rules[0].ID != "legacy" {
		t.Fatalf("legacy rule was not migrated: %#v", legacy.Rules)
	}

	var preferred schema.CryptographicAsset
	if err := json.Unmarshal([]byte(`{"rule":{"id":"legacy"},"rules":[{"id":"current"}]}`), &preferred); err != nil {
		t.Fatalf("Unmarshal current asset: %v", err)
	}
	if len(preferred.Rules) != 1 || preferred.Rules[0].ID != "current" {
		t.Fatalf("rules array did not take precedence: %#v", preferred.Rules)
	}
}

func TestInterimReportPublicJSONFieldNames(t *testing.T) {
	report := schema.InterimReport{
		Version: "1.6",
		Tool:    schema.ToolInfo{Name: "crypto-finder", Version: "0.1.0"},
		Rules:   schema.RulesInfo{Source: "remote", Name: "dca", Version: "v1", ChecksumSHA256: "abc"},
		Findings: []schema.Finding{{
			FilePath: "src/crypto.go", Language: "go",
			CryptographicAssets: []schema.CryptographicAsset{{
				StartLine: 1, EndLine: 2, StartCol: 3, EndCol: 4, Match: "cipher.NewGCM(block)",
				Rules:               []schema.RuleInfo{{ID: "go.crypto.aes", Message: "AES", Severity: "INFO", Version: "v1"}},
				Status:              "reviewed",
				Metadata:            map[string]string{"assetType": "algorithm"},
				ParameterConditions: []paramcondition.Condition{{Raw: "param[0]==yes"}},
				OID:                 "2.16.840.1.101.3.4.1.2",
				FindingID:           "a1b2c3d4",
				OccurrenceKey:       "v1:1234567890abcdef",
				Source:              "dependency",
				DependencyInfo:      &schema.DependencyInfo{Module: "golang.org/x/crypto", Version: "v0.1.0", PURL: "pkg:golang/golang.org/x/crypto@v0.1.0"},
			}},
		}},
	}
	data, err := json.Marshal(report)
	if err != nil {
		t.Fatalf("Marshal: %v", err)
	}
	var got map[string]any
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatalf("Unmarshal: %v", err)
	}
	assertJSONKeys(t, got, "report", "findings", "rules", "tool", "version")
	assertJSONKeys(t, got["tool"].(map[string]any), "tool", "name", "version")
	assertJSONKeys(t, got["rules"].(map[string]any), "rules", "checksum_sha256", "name", "source", "version")
	finding := got["findings"].([]any)[0].(map[string]any)
	assertJSONKeys(t, finding, "finding", "cryptographic_assets", "file_path", "language")
	asset := finding["cryptographic_assets"].([]any)[0].(map[string]any)
	assertJSONKeys(t, asset, "asset", "dependency_info", "end_col", "end_line", "finding_id", "match", "occurrence_key", "metadata", "oid", "parameter_conditions", "rules", "source", "start_col", "start_line", "status")
	assertJSONKeys(t, asset["rules"].([]any)[0].(map[string]any), "rule", "id", "message", "severity", "version")
	assertJSONKeys(t, asset["dependency_info"].(map[string]any), "dependency_info", "module", "purl", "version")
}

func assertJSONKeys(t *testing.T, object map[string]any, name string, want ...string) {
	t.Helper()
	if len(object) != len(want) {
		t.Fatalf("%s keys = %v, want %v", name, object, want)
	}
	for _, key := range want {
		if _, ok := object[key]; !ok {
			t.Errorf("%s missing JSON key %q", name, key)
		}
	}
}

// A per-value asset's resolved condition is part of its identity, so it must
// survive a report published by one scan and read by another.
func TestCryptographicAsset_ConditionedValueRoundTrips(t *testing.T) {
	asset := schema.CryptographicAsset{StartLine: 70, EndLine: 70, Match: "Mac.getInstance(name)", ConditionedValue: "param[0]==HmacMD5"}
	raw, err := json.Marshal(asset)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	if fields["conditioned_value"] != "param[0]==HmacMD5" {
		t.Errorf("conditioned_value = %v in %s", fields["conditioned_value"], raw)
	}
	var back schema.CryptographicAsset
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.ConditionedValue != asset.ConditionedValue {
		t.Errorf("read back %q, want %q", back.ConditionedValue, asset.ConditionedValue)
	}

	plain, err := json.Marshal(schema.CryptographicAsset{Match: "x"})
	if err != nil {
		t.Fatal(err)
	}
	var plainFields map[string]any
	if err := json.Unmarshal(plain, &plainFields); err != nil {
		t.Fatal(err)
	}
	if _, ok := plainFields["conditioned_value"]; ok {
		t.Errorf("conditioned_value emitted on an asset without one: %s", plain)
	}
}

// An asset matched on an argument span keeps the columns of the call that
// encloses it, which locate the crypto call in a report read back by another
// scan.
func TestCryptographicAsset_TerminalColumnsRoundTrip(t *testing.T) {
	asset := schema.CryptographicAsset{StartLine: 87, EndLine: 87, StartCol: 31, EndCol: 52, TerminalStartCol: 13, TerminalEndCol: 53, Match: "cipher.init(true, new KeyParameter(key));"}
	raw, err := json.Marshal(asset)
	if err != nil {
		t.Fatal(err)
	}
	var back schema.CryptographicAsset
	if err := json.Unmarshal(raw, &back); err != nil {
		t.Fatal(err)
	}
	if back.TerminalStartCol != 13 || back.TerminalEndCol != 53 {
		t.Errorf("read back terminal columns %d-%d from %s, want 13-53", back.TerminalStartCol, back.TerminalEndCol, raw)
	}

	plain, err := json.Marshal(schema.CryptographicAsset{Match: "x", StartCol: 1, EndCol: 2})
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]any
	if err := json.Unmarshal(plain, &fields); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"terminal_start_col", "terminal_end_col"} {
		if _, ok := fields[key]; ok {
			t.Errorf("%s emitted on an asset without one: %s", key, plain)
		}
	}
}

// An asset's classical assessment is written as "classical", beside "pqc",
// and an asset without one carries no key at all.
func TestCryptographicAssetClassicalWireShape(t *testing.T) {
	asset := schema.CryptographicAsset{Classical: &schema.ClassicalAssessment{
		Status: "broken", Family: "MD5", DecidedBy: "MD5", Reason: "collisions",
		Citations:      []schema.ClassicalCitation{{Document: "Doc", Section: "Sec. 1", URL: "https://example.com/doc"}},
		Missing:        []string{"key_bits"},
		DatasetVersion: "1.6.0",
	}}
	data, err := json.Marshal(asset)
	if err != nil {
		t.Fatal(err)
	}
	var got struct {
		Classical map[string]any `json:"classical"`
	}
	if err := json.Unmarshal(data, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"status": "broken", "family": "MD5", "decided_by": "MD5", "reason": "collisions",
		"citations":       []any{map[string]any{"document": "Doc", "section": "Sec. 1", "url": "https://example.com/doc"}},
		"missing":         []any{"key_bits"},
		"dataset_version": "1.6.0",
	}
	if !reflect.DeepEqual(got.Classical, want) {
		t.Errorf("classical = %v, want %v", got.Classical, want)
	}

	data, err = json.Marshal(schema.CryptographicAsset{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), `"classical"`) {
		t.Errorf("an asset without an assessment wrote one: %s", data)
	}
}

// A code asset always serializes its origin and its lines.
func TestCodeAssetKeepsOriginAndLines(t *testing.T) {
	data, err := json.Marshal(schema.CryptographicAsset{StartLine: 5, EndLine: 6, Origin: schema.OriginCode})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`"start_line":5`, `"end_line":6`, `"origin":"code"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("%s lacks %s", data, want)
		}
	}
	if strings.Contains(string(data), "config_entry") {
		t.Errorf("%s carries config_entry", data)
	}
	if got := schema.Origins(); !reflect.DeepEqual(got, []string{"code", "config"}) {
		t.Errorf("Origins() = %v", got)
	}
}
