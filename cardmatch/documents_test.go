// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func syntheticDocument(i int) string {
	return fmt.Sprintf(`format: scanoss-cards/3
rules:
  example.rule%d:
    severity: INFO
    message: "Synthetic rule %d"
    purl: pkg:generic/example
    pending: "Exercise file ordering"
cards: []
`, i, i)
}

func TestParallelLoadPreservesRecordsAndSkips(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	files := map[string]string{
		"000.cards": "format: scanoss-cards/99",
		"001.cards": "date: 2026-01-01",
		"002.cards": "rules: [",
		"003.cards": "",
		"099.yaml":  "format: scanoss-cards/99",
	}
	for i := 4; i < 99; i++ {
		files[fmt.Sprintf("%03d.cards", i)] = syntheticDocument(i)
	}
	dir := writeCards(t, files)
	serial, err := Load("", dir, "", Options{SkipBadCards: true})
	if err != nil {
		t.Fatal(err)
	}
	got, err := Load("", dir, "", Options{ParallelLoad: true, SkipBadCards: true})
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Rules()) != 95 || !reflect.DeepEqual(got.Rules(), serial.Rules()) {
		t.Fatal("parallel load changed rule records or file order")
	}
	if len(got.Skipped()) != 4 || !reflect.DeepEqual(got.Skipped(), serial.Skipped()) {
		t.Fatalf("skips = %+v, want %+v", got.Skipped(), serial.Skipped())
	}
	// The later scalar panic must not displace the first file's error.
	if _, err := Load("", dir, "", Options{ParallelLoad: true}); err == nil || !strings.Contains(err.Error(), "000.cards") {
		t.Fatalf("first error = %v", err)
	}
}

func TestParallelLoadStrictPanicReachesCaller(t *testing.T) {
	defer runtime.GOMAXPROCS(runtime.GOMAXPROCS(2))
	dir := writeCards(t, map[string]string{
		"a.cards": "date: 2026-01-01",
		"b.cards": syntheticDocument(1),
	})
	defer func() {
		if got := recover(); !strings.Contains(fmt.Sprint(got), "timestamp scalar") {
			t.Fatalf("unexpected panic value %v", got)
		}
	}()
	_, _ = Load("", dir, "", Options{ParallelLoad: true})
}

func TestParallelLoadKeepsCustomLanguageCallbackSerial(t *testing.T) {
	dir := writeCards(t, map[string]string{
		"a.cards": "format: scanoss-cards/3\nrules: {}",
		"b.cards": "format: scanoss-cards/3\nrules: {}",
	})
	var files []string
	_, err := Load("", dir, "", Options{ParallelLoad: true, LanguageOf: func(path string) string {
		files = append(files, filepath.Base(path))
		return ""
	}})
	if err != nil || !reflect.DeepEqual(files, []string{"a.cards", "b.cards"}) {
		t.Fatalf("calls = %v, error = %v", files, err)
	}
}

func BenchmarkLoadCardFiles(b *testing.B) {
	dir := b.TempDir()
	const count = 512
	for i := range count {
		name := filepath.Join(dir, fmt.Sprintf("%03d.cards", i))
		if err := os.WriteFile(name, []byte(syntheticDocument(i)), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	for _, parallel := range []bool{false, true} {
		b.Run(fmt.Sprintf("parallel=%t", parallel), func(b *testing.B) {
			b.ReportAllocs()
			for b.Loop() {
				a, err := Load("", dir, "", Options{ParallelLoad: parallel})
				if err != nil || len(a.Rules()) != count {
					b.Fatalf("incomplete ruleset, error = %v", err)
				}
			}
		})
	}
}
