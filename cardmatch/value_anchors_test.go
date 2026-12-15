// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/scanoss/reach/graphfrag"
)

// The anchors of a fragment are decoded once, whoever asks.
func TestCallAnchorsDecodedOnce(t *testing.T) {
	raw, err := json.Marshal([]graphfrag.GraphFragmentCallAnchor{{Line: 3}})
	if err != nil {
		t.Fatal(err)
	}
	frag, fr := &FragmentJSON{CallAnchors: raw}, &Frag{}
	first := fr.callAnchors(frag)
	frag.CallAnchors = []byte(`[]`)
	if again := fr.callAnchors(frag); len(first) != 1 || !reflect.DeepEqual(first, again) {
		t.Errorf("anchors = %v, then %v", first, again)
	}
}
