// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package affected

import (
	"errors"
	"math/big"
	"slices"
	"strings"
)

// Maven ordering follows Apache Maven's ComparableVersion: a version is a
// nested list of numbers and qualifiers, a '-' or a digit/letter transition
// opens a sublist, trailing nulls (0, "", "ga", "final") are dropped, and
// qualifiers rank alpha < beta < milestone < rc < snapshot < release < sp <
// anything else. It is a port of the algorithm, kept small; versions Maven
// itself would accept always parse.

type mavenItem interface {
	compare(o mavenItem) int // o may be nil: compare against "null"
	isNull() bool
}

type mavenInt struct{ n *big.Int }

type mavenString struct{ value string }

type mavenList struct{ items []mavenItem }

var mavenQualifiers = []string{"alpha", "beta", "milestone", "rc", "snapshot", "", "sp"}

const mavenReleaseIndex = "5" // index of "" in mavenQualifiers

func (i mavenInt) isNull() bool { return i.n.Sign() == 0 }

func (i mavenInt) compare(o mavenItem) int {
	switch o := o.(type) {
	case nil:
		if i.isNull() {
			return 0
		}
		return 1
	case mavenInt:
		return i.n.Cmp(o.n)
	}
	return 1 // a number is newer than a qualifier or a sublist
}

func newMavenString(s string, followedByDigit bool) mavenString {
	if followedByDigit && len(s) == 1 {
		switch s[0] {
		case 'a':
			s = "alpha"
		case 'b':
			s = "beta"
		case 'm':
			s = "milestone"
		}
	}
	switch s {
	case "ga", "final", "release":
		s = ""
	case "cr":
		s = "rc"
	}
	return mavenString{s}
}

// key is the qualifier's rank as a string: known ones by index, others after
// them, lexically.
func (s mavenString) key() string {
	for i, q := range mavenQualifiers {
		if q == s.value {
			return string(rune('0' + i))
		}
	}
	return string(rune('0'+len(mavenQualifiers))) + "-" + s.value
}

func (s mavenString) isNull() bool { return s.key() == mavenReleaseIndex }

func (s mavenString) compare(o mavenItem) int {
	switch o := o.(type) {
	case nil:
		return strings.Compare(s.key(), mavenReleaseIndex)
	case mavenInt:
		return -1
	case mavenString:
		return strings.Compare(s.key(), o.key())
	}
	return -1
}

func (l *mavenList) isNull() bool { return len(l.items) == 0 }

func (l *mavenList) compare(o mavenItem) int {
	switch o := o.(type) {
	case nil:
		if len(l.items) == 0 {
			return 0
		}
		return l.items[0].compare(nil)
	case mavenInt:
		return -1
	case mavenString:
		return 1
	case *mavenList:
		for i := 0; i < len(l.items) || i < len(o.items); i++ {
			var left, right mavenItem
			if i < len(l.items) {
				left = l.items[i]
			}
			if i < len(o.items) {
				right = o.items[i]
			}
			var c int
			switch {
			case left == nil && right == nil:
				c = 0
			case left == nil:
				c = -right.compare(nil)
			default:
				c = left.compare(right)
			}
			if c != 0 {
				return c
			}
		}
	}
	return 0
}

// normalize drops trailing null items, stopping at the first non-null item
// that is not a sublist.
func (l *mavenList) normalize() {
	for i := len(l.items) - 1; i >= 0; i-- {
		last := l.items[i]
		if last.isNull() {
			l.items = slices.Delete(l.items, i, i+1)
			continue
		}
		if _, isList := last.(*mavenList); !isList {
			break
		}
	}
}

var errEmptyMavenVersion = errors.New("empty maven version")

func parseMaven(version string) (*mavenList, error) {
	version = strings.ToLower(strings.TrimSpace(version))
	if version == "" {
		return nil, errEmptyMavenVersion
	}
	root := &mavenList{}
	list := root
	stack := []*mavenList{root}
	isDigit := false
	start := 0
	item := func(digit bool, s string) mavenItem {
		if digit {
			n, ok := new(big.Int).SetString(s, 10)
			if !ok {
				n = new(big.Int)
			}
			return mavenInt{n}
		}
		return newMavenString(s, false)
	}
	open := func() {
		child := &mavenList{}
		list.items = append(list.items, child)
		list = child
		stack = append(stack, child)
	}
	for i := 0; i < len(version); i++ {
		c := version[i]
		switch {
		case c == '.':
			if i == start {
				list.items = append(list.items, mavenInt{new(big.Int)})
			} else {
				list.items = append(list.items, item(isDigit, version[start:i]))
			}
			start = i + 1
		case c == '-':
			if i == start {
				list.items = append(list.items, mavenInt{new(big.Int)})
			} else {
				list.items = append(list.items, item(isDigit, version[start:i]))
			}
			start = i + 1
			open()
		case c >= '0' && c <= '9':
			if !isDigit && i > start {
				list.items = append(list.items, newMavenString(version[start:i], true))
				start = i
				open()
			}
			isDigit = true
		default:
			if isDigit && i > start {
				list.items = append(list.items, item(true, version[start:i]))
				start = i
				open()
			}
			isDigit = false
		}
	}
	if len(version) > start {
		list.items = append(list.items, item(isDigit, version[start:]))
	}
	for i := len(stack) - 1; i >= 0; i-- {
		stack[i].normalize()
	}
	return root, nil
}

func compareMaven(a, b string) (int, error) {
	la, err := parseMaven(a)
	if err != nil {
		return 0, err
	}
	lb, err := parseMaven(b)
	if err != nil {
		return 0, err
	}
	return la.compare(lb), nil
}
