// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cryptoreach

import (
	"encoding/json"
	"strings"
	"testing"
)

// Served blocks describe code: origin and config_entry are never served, and
// a finding of any other origin, read from a configuration file or one not known yet, is left out.
func TestServedFindingsLeaveConfigFindingsOut(t *testing.T) {
	const findings = `{"version":"1.12","findings":[
		{"file_path":"a.go","language":"go","cryptographic_assets":[
			{"finding_id":"c","match":"md5.New()","source":"direct","start_line":3,"end_line":3,"origin":"code",
			 "metadata":{"assetType":"algorithm","algorithmName":"MD5"}},
			{"finding_id":"f","match":"ssl_protocols TLSv1.2;","source":"direct","start_line":4,"end_line":4,"origin":"config",
			 "config_entry":{"format":"nginx","path":["ssl_protocols"],"offset":0},
			 "metadata":{"assetType":"protocol","protocolType":"tls","protocolVersion":"1.2"}}]},
		{"file_path":"certs/server.der","language":"config","cryptographic_assets":[
			{"finding_id":"d","match":"der certificate","source":"direct","origin":"config",
			 "config_entry":{"format":"der","path":["certificate","fingerprintSHA256"],"offset":0},
			 "metadata":{"assetType":"certificate"}}]},
		{"file_path":"lib.so","language":"c","cryptographic_assets":[
			{"finding_id":"e","match":"AES","source":"direct","start_line":1,"end_line":1,"origin":"embedded",
			 "metadata":{"assetType":"algorithm","algorithmName":"AES"}}]}]}`
	stored, err := DecodeStoredReport([]byte(findings), "")
	if err != nil {
		t.Fatalf("DecodeStoredReport: %v", err)
	}
	if len(stored.Findings) != 1 || stored.Count != 1 || len(stored.Findings[0].CryptographicAssets) != 1 {
		t.Fatalf("served %d files, %d assets; want the code asset only", len(stored.Findings), stored.Count)
	}
	data, _ := json.Marshal(stored.Findings[0].CryptographicAssets[0])
	if strings.Contains(string(data), `"origin"`) || strings.Contains(string(data), "config_entry") || !strings.Contains(string(data), `"start_line":3`) {
		t.Errorf("code asset served as %s", data)
	}
}
