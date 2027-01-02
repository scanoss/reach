// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package pqc

import (
	"encoding/json"
	"reflect"
	"slices"
	"strings"
	"testing"

	pqcdataset "github.com/scanoss/crypto-pqc-dataset"

	"github.com/scanoss/reach/cryptoreach/schema"
)

const bctls = "pkg:maven/org.bouncycastle/bctls-jdk18on@1.78" // offers X25519 and the NIST curves

func block(t *testing.T, raw string) *Classification {
	t.Helper()
	var c Classification
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatal(err)
	}
	return &c
}

// oldBlock is a block as producers wrote it before dates were per finding.
func oldBlock(t *testing.T, family, version string) *Classification {
	t.Helper()
	return block(t, `{"status":"vulnerable","family":"`+family+`","deadline":2030,"deadlines":[`+
		`{"source":"NIST IR 8547","deprecated_after":2030,"disallowed_after":2035,"citation":"draft"},`+
		`{"source":"CNSA 2.0","migrate_by":2030,"citation":"cnsa"}],"dataset_version":"`+version+`"}`)
}

func sources(c *Classification) []string {
	var out []string
	for _, d := range c.Deadlines {
		out = append(out, d.Source)
	}
	return out
}

// checkUncertain fails when c passes superseded or family dates for the
// finding's own.
func checkUncertain(t *testing.T, name string, c *Classification) {
	t.Helper()
	if slices.Contains(sources(c), pqcdataset.SourceNISTIR8547) {
		t.Errorf("%s: serves superseded dates: %+v", name, c)
	}
	if c.NIST != nil && c.NIST.Basis == schema.BasisExact {
		t.Errorf("%s: claims exact dates: %+v", name, c.NIST)
	}
}

// What a TLS finding states decides, in whichever field; the defaults of its
// library are for a finding that states nothing.
func TestStatedFactsOverrideLibraryDefaults(t *testing.T) {
	for suite, want := range map[string]struct{ family, nist, basis string }{
		"TLS_RSA_WITH_AES_128_CBC_SHA":          {"RSA", schema.NISTDisallowed, schema.BasisExact},
		"AES128-SHA":                            {"RSA", schema.NISTDisallowed, schema.BasisExact},
		"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256": {"ECDH", schema.NISTDeprecated, schema.BasisInferred},
	} {
		raw := json.RawMessage(`{"assetType":"protocol","protocolType":"tls","protocolCipherSuites":"` + suite + `"}`)
		got := CurrentInLibrary(oldBlock(t, "ECDH", "1.8.0"), raw, bctls, nil)
		if got == nil || got.Family != want.family || got.NIST == nil || got.NIST.Status != want.nist || got.NIST.Basis != want.basis {
			t.Errorf("%s: %+v, want %+v", suite, got, want)
		}
	}
	for _, field := range statingFields {
		for _, value := range []string{`"private-value"`, `["P-384"]`} {
			raw := json.RawMessage(`{"assetType":"protocol","protocolType":"tls","` + field + `":` + value + `}`)
			got := CurrentInLibrary(oldBlock(t, "ECDH", "1.8.0"), raw, bctls, nil)
			if got == nil || got.Status != "vulnerable" {
				t.Errorf("%s=%s: lost the verdict: %+v", field, value, got)
				continue
			}
			checkUncertain(t, field+"="+value, got)
		}
	}
	// A field that states no suite, group or size leaves the defaults in use.
	for _, field := range []string{"protocolVersion", "protocolName", "algorithmMode", "materialType", "operation", "algorithmPrimitive"} {
		raw := json.RawMessage(`{"assetType":"protocol","protocolType":"tls","` + field + `":"x"}`)
		if got := CurrentInLibrary(oldBlock(t, "ECDH", "1.8.0"), raw, bctls, nil); got == nil || got.NIST == nil || got.NIST.Basis != schema.BasisExact {
			t.Errorf("%s states no group, yet the defaults were not used: %+v", field, got)
		}
	}
}

// A mined verdict survives metadata that cannot replace it, with its other
// sources and without the superseded dates.
func TestCurrentNeverLosesAVerdict(t *testing.T) {
	for _, metadata := range []string{``, `{}`, `null`, `not json`, `[]`, `{"ellipticCurve":"P-384"}`, `{"algorithmFamily":"Kupyna"}`, `{"algorithmFamily":["ECDSA"]}`} {
		for _, version := range []string{"1.8.0", pqcdataset.Version(), "99.0.0"} {
			name := metadata + " " + version
			mined := oldBlock(t, "ECDSA", version)
			got := Current(mined, json.RawMessage(metadata))
			if got == nil || got.Status != "vulnerable" || got.Family != "ECDSA" || got.DatasetVersion != version {
				t.Errorf("%s: %+v, want the mined verdict", name, got)
				continue
			}
			if !slices.Contains(sources(got), pqcdataset.SourceCNSA2) || got.NIST == nil {
				t.Errorf("%s: %+v, want inferred NIST dates and CNSA's", name, got)
			}
			checkUncertain(t, name, got)
		}
	}
	got := Current(oldBlock(t, "Other", "1.8.0"), nil)
	if got == nil || got.NIST != nil || got.Deadline != 2030 || !reflect.DeepEqual(sources(got), []string{"CNSA 2.0"}) {
		t.Errorf("unknown family: %+v, want CNSA's date alone", got)
	}
	safe := &Classification{Status: "safe", Family: "ML-KEM", DatasetVersion: "1.8.0"}
	if got := Current(safe, json.RawMessage(`{}`)); !reflect.DeepEqual(got, safe) {
		t.Errorf("safe verdict became %+v", got)
	}
}

// A newer dataset's block keeps its version, verdict and other sources.
func TestCurrentKeepsANewerBlock(t *testing.T) {
	newer := func(family string) *Classification {
		c := oldBlock(t, family, "99.0.0")
		c.Deadlines = append(c.Deadlines, Deadline{Source: "Other", MigrateBy: 2026, Citation: "other"})
		return c
	}
	p384 := json.RawMessage(`{"algorithmFamily":"ECDSA","ellipticCurve":"P-384"}`)
	got := Current(newer("ECDSA"), p384)
	if got.DatasetVersion != "99.0.0" || got.Deadline != 2026 || got.NIST == nil || got.NIST.Basis != schema.BasisExact ||
		!reflect.DeepEqual(sources(got), []string{"Other", pqcdataset.SourceNISTTransitions, "CNSA 2.0"}) {
		t.Errorf("same family: %+v", got)
	}
	for _, family := range []string{"RSA", "Unheard-of"} {
		got := Current(newer(family), p384)
		if got.DatasetVersion != "99.0.0" || got.Family != family || got.Deadline != 2026 || !slices.Contains(sources(got), "Other") {
			t.Errorf("%s: %+v, want the newer verdict", family, got)
		}
		checkUncertain(t, family, got)
	}
	// An older block's other source stays too.
	older := newer("ECDSA")
	older.DatasetVersion = "1.8.0"
	if got := Current(older, p384); got.Deadline != 2026 || got.DatasetVersion != pqcdataset.Version() || !slices.Contains(sources(got), "Other") {
		t.Errorf("older block lost a source: %+v", got)
	}
	// A newer dataset may use a status this one does not know.
	unknown := Classify(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"})
	unknown.DatasetVersion, unknown.NIST.Status = "99.0.0", "withdrawn"
	if got := Current(unknown, p384); got != unknown {
		t.Errorf("newer status replaced: %+v", got)
	}
}

// A nist object that is malformed, incomplete or contradicts its block is
// computed again, and one that cannot be is uncertain.
func TestCurrentDistrustsAnIncoherentNIST(t *testing.T) {
	const url = `"url":"u"`
	nist := func(years string) string {
		return `{"source":"NIST Transition Timelines",` + years + `"citation":"c"}`
	}
	for name, body := range map[string]string{
		"empty":                  `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{}`,
		"not an object":          `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":true`,
		"missing not a list":     `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"approved","basis":"inferred","missing":"curve",` + url + `}`,
		"no basis":               `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"approved",` + url + `}`,
		"no url":                 `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"approved","basis":"exact"}`,
		"unknown status":         `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"fine","basis":"exact",` + url + `}`,
		"exact but missing":      `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"approved","basis":"exact","missing":["curve"],` + url + `}`,
		"inferred, none missing": `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"approved","basis":"inferred",` + url + `}`,
		"no schedule":            `"nist":{"status":"approved","basis":"exact",` + url + `}`,
		"superseded schedule":    `"deadline":2030,"deadlines":[{"source":"NIST IR 8547","deprecated_after":2030,"citation":"c"}],"nist":{"status":"approved","basis":"exact",` + url + `}`,
		"undated with a date":    `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"undated"}`,
		"disallowed with years":  `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"disallowed","basis":"exact",` + url + `}`,
		"deprecated in future":   `"deadline":2028,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"deprecated","basis":"exact",` + url + `}`,
		"wrong earliest year":    `"deadline":2040,"deadlines":[` + nist(`"deprecated_after":2028,`) + `],"nist":{"status":"approved","basis":"exact",` + url + `}`,
	} {
		raw := `{"status":"vulnerable","family":"ECDSA",` + body + `,"dataset_version":"` + pqcdataset.Version() + `"}`
		want := Classify(map[string]string{"algorithmFamily": "ECDSA", "ellipticCurve": "P-256"})
		if got := Current(block(t, raw), json.RawMessage(`{"algorithmFamily":"ECDSA","ellipticCurve":"P-256"}`)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want it computed again", name, got)
		}
		got := Current(block(t, raw), json.RawMessage(`{}`))
		if got == nil || got.Status != "vulnerable" {
			t.Errorf("%s: lost the verdict: %+v", name, got)
			continue
		}
		checkUncertain(t, name, got)
	}
	// Every block this package writes is trusted.
	for _, m := range []map[string]string{
		{"algorithmFamily": "ECDSA", "ellipticCurve": "P-384"},
		{"algorithmFamily": "ECDSA"},
		{"algorithmFamily": "ECDH", "algorithmName": "X25519"},
		{"assetType": "protocol", "protocolType": "tls", "algorithmName": "TLS_RSA_WITH_AES_128_GCM_SHA256"},
		{"algorithmFamily": "SHA-2"}, {"algorithmFamily": "Kupyna"},
	} {
		c := Classify(m)
		if got := Current(c, json.RawMessage(`{}`)); got != c {
			t.Errorf("%v: own block not trusted: %+v", m, got)
		}
	}
}

// One Refresher gives each finding what a fresh one gives it: neither the mined
// block nor the library of another finding with the same metadata leaks in, and
// no two findings share memory.
func TestRefresherKeepsFindingsApart(t *testing.T) {
	type finding struct {
		mined    *Classification
		metadata string
		purl     string
	}
	p256 := `{"algorithmFamily":"ECDSA","ellipticCurve":"P-256"}`
	findings := []finding{
		{nil, tlsNoAlgorithm, bctls},
		{oldBlock(t, "ECDH", "1.8.0"), tlsNoAlgorithm, bctls},
		{oldBlock(t, "ECDH", "1.8.0"), tlsNoAlgorithm, ""},
		{oldBlock(t, "RSA", "99.0.0"), tlsNoAlgorithm, bctls},
		{oldBlock(t, "ECDSA", "1.8.0"), p256, ""},
		{oldBlock(t, "ECDSA", "99.0.0"), p256, ""},
		{oldBlock(t, "RSA", "99.0.0"), p256, ""},
		{oldBlock(t, "RSA", "1.8.0"), p256, ""},
		{nil, p256, ""},
	}
	var shared Refresher
	for range 2 {
		for i, f := range findings {
			want := CurrentInLibrary(f.mined, json.RawMessage(f.metadata), f.purl, nil)
			got := shared.Current(f.mined, json.RawMessage(f.metadata), f.purl, nil)
			if !reflect.DeepEqual(got, want) {
				t.Errorf("finding %d: %+v, want %+v", i, got, want)
			}
			if got != nil { // a caller's change stays in its own finding
				got.Status = "changed"
				got.Deadlines[0].Citation = "changed"
				if got.NIST != nil {
					got.NIST.Status = "changed"
				}
			}
			if c := shared.CurrentClassical(nil, json.RawMessage(f.metadata)); c != nil {
				if fresh := CurrentClassical(nil, json.RawMessage(f.metadata)); !reflect.DeepEqual(c, fresh) {
					t.Errorf("finding %d: classical %+v, want %+v", i, c, fresh)
				}
				c.Status = "changed"
			}
		}
	}
}

func TestCurrentClassicalKeepsTheMinedVerdict(t *testing.T) {
	mined := &ClassicalAssessment{Status: "broken", Family: "MD5", DatasetVersion: "1.0.0"}
	for _, metadata := range []string{`{}`, `not json`, `{"algorithmFamily":"Kupyna"}`} {
		if got := CurrentClassical(mined, json.RawMessage(metadata)); got != mined {
			t.Errorf("%s: %+v, want the mined verdict", metadata, got)
		}
	}
	if got := CurrentClassical(mined, json.RawMessage(`{"algorithmFamily":"SHA-1"}`)); got == nil || got.Family != "SHA-1" {
		t.Errorf("SHA-1: %+v, want it computed again", got)
	}
}

// A block of a dataset with the same classical rules is reused, which must give
// what computing it again gives. A dataset bump makes this fail or stops the
// reuse, never serves an old verdict.
func TestSameClassicalRules(t *testing.T) {
	for _, metadata := range []string{
		`{"algorithmFamily":"RSA","keyLength":"1024"}`, `{"algorithmFamily":"MD5"}`, `{"algorithmFamily":"ECDSA","ellipticCurve":"P-256"}`,
		`{"protocolType":"tls","algorithmName":"TLSv1"}`, `{"algorithmFamily":"AES","algorithmMode":"ECB"}`,
	} {
		want := CurrentClassical(nil, json.RawMessage(metadata))
		mined := want.clone()
		mined.DatasetVersion = "1.8.0"
		if got := CurrentClassical(mined, json.RawMessage(metadata)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: %+v, want %+v", metadata, got, want)
		}
		mined.DatasetVersion, mined.Status = "1.7.0", "stale"
		if got := CurrentClassical(mined, json.RawMessage(metadata)); !reflect.DeepEqual(got, want) {
			t.Errorf("%s: a block with other rules was reused: %+v", metadata, got)
		}
	}
}

// The wire type and the report's type are two types: code that switches on both
// must keep compiling.
func TestSchemaConversion(t *testing.T) {
	kind := func(v any) string {
		switch v.(type) {
		case *Classification:
			return "wire"
		case *schema.PQCClassification:
			return "report"
		}
		return ""
	}
	c := Classify(map[string]string{"algorithmFamily": "ECDSA"})
	s := c.ToSchema()
	if kind(c) != "wire" || kind(s) != "report" {
		t.Fatal("the two types are not told apart")
	}
	a, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(s)
	if err != nil || string(a) != string(b) {
		t.Errorf("wire %s\nreport %s (%v)", a, b, err)
	}
	if back := FromSchema(s); !reflect.DeepEqual(back, c) {
		t.Errorf("round trip = %+v, want %+v", back, c)
	}
	s.NIST.Missing[0], s.Deadlines[0].Citation = "changed", "changed"
	if c.NIST.Missing[0] != "curve" || c.Deadlines[0].Citation == "changed" {
		t.Error("ToSchema shares memory")
	}
	if (*Classification)(nil).ToSchema() != nil || FromSchema(nil) != nil {
		t.Error("nil is not kept")
	}
}

// A stored verdict stays when the metadata lacks what it needs, whatever
// version wrote it and whether or not the family is still there.
func TestStoredVerdictsOutliveTheirFacts(t *testing.T) {
	type facts = map[string]string
	ecb := facts{"algorithmFamily": "AES", "algorithmMode": "ECB"}
	for _, full := range []facts{
		{"algorithmName": "X25519"}, {"algorithmFamily": "ECDSA", "ellipticCurve": "P-384", "keyLength": "384"},
		{"algorithmFamily": "RSA", "keyLength": "1024"}, {"algorithmName": "X25519MLKEM768"}, ecb, {"algorithmFamily": "MD5"},
	} {
		family := Classify(full).Family
		left := []facts{nil, {"operation": "sign"}, {"algorithmFamily": "Kupyna"}}
		if full["algorithmFamily"] != "" && full["algorithmMode"] == "" {
			left = append(left, facts{"algorithmFamily": family})
		}
		for _, l := range left {
			metadata, err := json.Marshal(l)
			if err != nil {
				t.Fatal(err)
			}
			for _, version := range []string{"1.7.0", "1.8.0", pqcdataset.Version(), "99.0.0"} {
				for _, decided := range []bool{true, false} {
					classical := ClassifyClassical(full)
					classical.DatasetVersion = version
					if !decided {
						classical.DecidedBy = ""
					}
					if got := CurrentClassical(classical, metadata); got == nil || got.Status != classical.Status || got.Family != classical.Family {
						t.Errorf("%v stored by %s, %s left: classical %+v, want %s", full, version, metadata, got, classical.Status)
					}
				}
				q := Classify(full)
				q.DatasetVersion = version
				if got := Current(q, metadata); got == nil || got.Status != q.Status || got.Family != family {
					t.Errorf("%v stored by %s, %s left: %+v, want %s", full, version, metadata, got, q.Status)
				}
			}
		}
	}
	// With the same rules, another verdict means that the metadata lost a fact.
	// Older rules did not say so, and the block is computed again.
	for version, want := range map[string]string{"1.7.0": "acceptable", "1.8.0": "deprecated", "1.9.0": "deprecated"} {
		stored := ClassifyClassical(ecb)
		stored.DatasetVersion, stored.DecidedBy = version, ""
		got := CurrentClassical(stored, json.RawMessage(`{"algorithmFamily":"AES"}`))
		if got.Status != want || got.DatasetVersion != pqcdataset.Version() {
			t.Errorf("AES stored by %s without its mode = %+v, want %s", version, got, want)
		}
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
