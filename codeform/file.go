// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package codeform

import (
	"encoding/json"
	"fmt"
)

// Ext is the extension of a stored File.
const Ext = ".forms"

// File is the stored forms of one advisory's fix, beside its card.
type File struct {
	Format string `json:"format"`
	// ID is the advisory and Purl the package, as the card names them.
	ID   string `json:"id"`
	Purl string `json:"purl"`
	// Aliases are the other ids of the advisory, so a reader needs no card.
	Aliases []string `json:"aliases,omitempty"`
	// FixCommits are the commits compiled, owner/repo@sha.
	FixCommits []string `json:"fix_commits"`
	// Forms is empty when None says why there is nothing to compare.
	Forms []Form `json:"forms,omitempty"`
	None  string `json:"none,omitempty"`
}

// ReadFile decodes a stored File. One written in another Format is an error:
// its hashes say nothing to this release.
func ReadFile(data []byte) (File, error) {
	var f File
	if err := json.Unmarshal(data, &f); err != nil {
		return File{}, fmt.Errorf("codeform: read forms: %w", err)
	}
	if f.Format != Format {
		return File{}, fmt.Errorf("codeform: forms in format %q, want %q", f.Format, Format)
	}
	if f.ID == "" || f.Purl == "" || (len(f.Forms) > 0) == (f.None != "") {
		return File{}, fmt.Errorf("codeform: forms of %q for %q: want an id, a purl, and forms or the reason for none", f.ID, f.Purl)
	}
	for _, x := range f.Forms {
		if x.Function == "" || !Supported(x.File) {
			return File{}, fmt.Errorf("codeform: forms of %s: %q in %q is not a function codeform reads", f.ID, x.Function, x.File)
		}
	}
	return f, nil
}
