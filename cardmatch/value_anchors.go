// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package cardmatch

import (
	"bytes"
	"encoding/json"
	"strconv"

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

// literalAnchors are the call anchors that carry a LITERAL node and that
// want asks for (nil: all of them). When no other reader decoded the
// anchors, only those are: they are few among many, and a card binds its
// variables as text, so the calls it reads are known only by place.
func (fr *Frag) literalAnchors(frag *FragmentJSON, want func(function, line int) bool) []graphfrag.GraphFragmentCallAnchor {
	if fr.anchorsRead || frag.Anchors != nil {
		return fr.callAnchors(frag)
	}
	raw := frag.CallAnchors
	var out []graphfrag.GraphFragmentCallAnchor
	for from := 0; ; {
		hit := bytes.Index(raw[from:], literalKind)
		if hit < 0 {
			return out
		}
		start, ok := anchorStart(raw, from+hit)
		end := jsonValueEnd(raw, start)
		if !ok || end <= from+hit {
			return fr.callAnchors(frag) // not written as expected: read them all
		}
		function, line, ok := anchorPlace(raw[start:end])
		if !ok {
			return fr.callAnchors(frag)
		}
		if want == nil || want(function, line) {
			var a graphfrag.GraphFragmentCallAnchor
			if err := json.Unmarshal(raw[start:end], &a); err != nil {
				return fr.callAnchors(frag)
			}
			out = append(out, a)
		}
		from = end
	}
}

// jsonValueEnd is where the array or object that starts at start ends; -1
// when it does not.
func jsonValueEnd(raw []byte, start int) int {
	depth, quoted := 0, false
	for i := start; i < len(raw); i++ {
		switch c := raw[i]; {
		case quoted:
			switch c {
			case '\\':
				i++
			case '"':
				quoted = false
			}
		case c == '"':
			quoted = true
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			if depth--; depth == 0 {
				return i + 1
			}
		}
	}
	return -1
}

// anchorPlace reads the function and line an anchor starts with.
func anchorPlace(anchor []byte) (function, line int, ok bool) {
	rest, found := bytes.CutPrefix(anchor, []byte("["))
	first, rest, comma := bytes.Cut(rest, []byte(","))
	second, _, more := bytes.Cut(rest, []byte(","))
	if !found || !comma || !more {
		return 0, 0, false
	}
	function, errFunction := strconv.Atoi(string(bytes.TrimSpace(first)))
	line, errLine := strconv.Atoi(string(bytes.TrimSpace(second)))
	return function, line, errFunction == nil && errLine == nil
}

// literalKind is how an anchor's JSON writes the kind of a LITERAL node. A
// string holding the same text writes its quotes escaped.
var literalKind = []byte(`"` + srcLiteral + `"`)

// literalDepth is how deep an argument's own LITERAL node is in its anchor:
// the anchor, its argument sources, the argument, the node.
const literalDepth = 4

// anchorStart is where the anchor starts whose first LITERAL node has its
// kind at hit, found backwards so the anchors before it are never read.
func anchorStart(raw []byte, hit int) (int, bool) {
	depth, quoted := 0, false
	for i := hit - 1; i >= 0; i-- {
		switch c := raw[i]; {
		case c == '"':
			escapes := 0
			for j := i - 1; j >= 0 && raw[j] == '\\'; j-- {
				escapes++
			}
			if escapes%2 == 0 {
				quoted = !quoted
			}
		case quoted:
		case c == ']' || c == '}':
			depth--
		case c == '[' || c == '{':
			if depth++; depth == literalDepth {
				return i, c == '['
			}
		}
	}
	return 0, false
}
