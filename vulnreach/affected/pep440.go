// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import (
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"
)

// pep440Re is PEP 440's grammar (packaging's VERSION_PATTERN): epochs, pre,
// post and dev releases and a local segment. Legacy versions do not match and
// are not orderable.
var pep440Re = regexp.MustCompile(`(?i)^v?` +
	`(?:(?P<epoch>[0-9]+)!)?` +
	`(?P<release>[0-9]+(?:\.[0-9]+)*)` +
	`(?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?` +
	`(?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?` +
	`(?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?` +
	`(?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?$`)

// pepPart is an optional numbered part: pre-release letter, post or dev.
type pepPart struct {
	set    bool
	letter int // pre-release: a=0 b=1 rc=2
	n      *big.Int
}

type pepVersion struct {
	epoch   *big.Int
	release []*big.Int // trailing zeros removed
	pre     pepPart
	post    pepPart
	dev     pepPart
	local   []string
}

func parsePEP440(s string) (pepVersion, error) {
	s = strings.TrimSpace(s)
	m := pep440Re.FindStringSubmatch(s)
	if m == nil {
		return pepVersion{}, fmt.Errorf("version %q is not PEP 440", s)
	}
	group := func(name string) string { return m[pep440Re.SubexpIndex(name)] }
	num := func(v string) *big.Int {
		n, ok := new(big.Int).SetString(v, 10)
		if !ok {
			return new(big.Int)
		}
		return n
	}
	v := pepVersion{epoch: num(group("epoch"))}
	for _, part := range strings.Split(group("release"), ".") {
		v.release = append(v.release, num(part))
	}
	for len(v.release) > 1 && v.release[len(v.release)-1].Sign() == 0 {
		v.release = v.release[:len(v.release)-1]
	}
	if group("pre") != "" {
		letter := 0
		switch strings.ToLower(group("pre_l")) {
		case "b", "beta":
			letter = 1
		case "c", "rc", "pre", "preview":
			letter = 2
		}
		v.pre = pepPart{set: true, letter: letter, n: num(group("pre_n"))}
	}
	if group("post") != "" {
		n := group("post_n1")
		if n == "" {
			n = group("post_n2")
		}
		v.post = pepPart{set: true, n: num(n)}
	}
	if group("dev") != "" {
		v.dev = pepPart{set: true, n: num(group("dev_n"))}
	}
	if local := group("local"); local != "" {
		v.local = strings.FieldsFunc(strings.ToLower(local), func(r rune) bool { return r == '.' || r == '-' || r == '_' })
	}
	return v, nil
}

// comparePEP440 orders versions as PEP 440 does: epoch, release, then
// dev < pre < (final) < post, with a dev release of X before X's own
// pre-releases.
func comparePEP440(a, b string) (int, error) {
	va, err := parsePEP440(a)
	if err != nil {
		return 0, err
	}
	vb, err := parsePEP440(b)
	if err != nil {
		return 0, err
	}
	if c := va.epoch.Cmp(vb.epoch); c != 0 {
		return c, nil
	}
	if c := slices.CompareFunc(va.release, vb.release, func(x, y *big.Int) int { return x.Cmp(y) }); c != 0 {
		// A shorter release is padded with zeros, and trailing zeros were
		// removed, so a plain lexicographic compare over-orders only when
		// one is a prefix of the other, which means the longer has a
		// non-zero tail and is larger: what CompareFunc returns.
		return c, nil
	}
	if c := va.preKey().cmp(vb.preKey()); c != 0 {
		return c, nil
	}
	if c := va.postKey().cmp(vb.postKey()); c != 0 {
		return c, nil
	}
	if c := va.devKey().cmp(vb.devKey()); c != 0 {
		return c, nil
	}
	return slices.CompareFunc(va.local, vb.local, comparePEPLocal), nil
}

// rankedKey is a sortable part: rank orders absent and infinite parts, then
// letter and n order set ones.
type rankedKey struct {
	rank   int // -1 before every set part, 0 a set part, 1 after
	letter int
	n      *big.Int
}

func (k rankedKey) cmp(o rankedKey) int {
	if k.rank != o.rank {
		if k.rank < o.rank {
			return -1
		}
		return 1
	}
	if k.rank != 0 {
		return 0
	}
	if k.letter != o.letter {
		if k.letter < o.letter {
			return -1
		}
		return 1
	}
	return k.n.Cmp(o.n)
}

func (v pepVersion) preKey() rankedKey {
	switch {
	case v.pre.set:
		return rankedKey{letter: v.pre.letter, n: v.pre.n}
	case !v.post.set && v.dev.set:
		return rankedKey{rank: -1} // 1.0.dev1 sorts before 1.0a1
	}
	return rankedKey{rank: 1}
}

func (v pepVersion) postKey() rankedKey {
	if v.post.set {
		return rankedKey{n: v.post.n}
	}
	return rankedKey{rank: -1}
}

func (v pepVersion) devKey() rankedKey {
	if v.dev.set {
		return rankedKey{n: v.dev.n}
	}
	return rankedKey{rank: 1}
}

// comparePEPLocal orders local segments: numeric ones above alphabetic ones,
// numbers by value, words lexically.
func comparePEPLocal(a, b string) int {
	na, aok := new(big.Int).SetString(a, 10)
	nb, bok := new(big.Int).SetString(b, 10)
	switch {
	case aok && bok:
		return na.Cmp(nb)
	case aok:
		return 1
	case bok:
		return -1
	}
	return strings.Compare(a, b)
}
