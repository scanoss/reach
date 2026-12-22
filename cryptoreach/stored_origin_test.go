// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cryptoreach

import (
	"encoding/json"
	"strings"
	"testing"
)

// A served code finding keeps its pre-1.12 bytes; a file finding names its origin.
func TestServedFindingsNameOnlyFileOrigins(t *testing.T) {
	const findings = `{"version":"1.12","findings":[{"file_path":"a.go","language":"go","cryptographic_assets":[
		{"finding_id":"c","match":"md5.New()","source":"direct","start_line":3,"end_line":3,"origin":"code",
		 "metadata":{"assetType":"algorithm","algorithmName":"MD5"}},
		{"finding_id":"f","match":"ssl_protocols TLSv1.2;","source":"direct","start_line":4,"end_line":4,"origin":"file",
		 "config_entry":{"format":"nginx","path":["http","ssl_protocols"],"offset":66},
		 "metadata":{"assetType":"protocol","protocolType":"tls","protocolVersion":"1.2"}}]}]}`
	stored, err := DecodeStoredReport([]byte(findings), "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	assets := stored.Findings[0].CryptographicAssets
	code, _ := json.Marshal(assets[0])
	if strings.Contains(string(code), `"origin"`) || !strings.Contains(string(code), `"start_line":3`) {
		t.Errorf("code asset served as %s", code)
	}
	file, _ := json.Marshal(assets[1])
	if !strings.Contains(string(file), `"origin":"file"`) || !strings.Contains(string(file), `"config_entry"`) {
		t.Errorf("file asset served as %s", file)
	}
}
