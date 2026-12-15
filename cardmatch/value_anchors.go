// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"

	"github.com/scanoss/reach/graphfrag"
)

// callAnchors are the fragment's call anchors, decoded once for the match.
func (fr *Frag) callAnchors(frag *FragmentJSON) []graphfrag.GraphFragmentCallAnchor {
	if !fr.anchorsRead {
		fr.anchorsRead = true
		fr.anchors = frag.Anchors
		if fr.anchors == nil && len(frag.CallAnchors) > 0 {
			if err := json.Unmarshal(frag.CallAnchors, &fr.anchors); err != nil {
				fr.anchors = nil
			}
		}
	}
	return fr.anchors
}
