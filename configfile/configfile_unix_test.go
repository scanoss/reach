// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

//go:build unix

package configfile

import (
	"path/filepath"
	"syscall"
	"testing"
)

// A FIFO is never read: reading one would wait for a writer forever.
func TestAFIFOIsNeverRead(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "tls.json")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skip(err)
	}
	if _, err := readAtMost(fifo, 1024); err == nil {
		t.Error("read a FIFO")
	}
	entries, warnings, err := Scan(fifo, Options{Patterns: testPatterns})
	if err != nil || len(entries) != 0 || len(warnings) != 1 {
		t.Errorf("entries %v, warnings %v, err %v", entries, warnings, err)
	}
}
