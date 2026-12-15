// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/scanoss/reach/cardmatch"
	"github.com/scanoss/reach/vulnreach/affected"
)

// MetadataKey is the rule metadata block that holds an advisory's identity and
// provenance.
const MetadataKey = "vuln"

// RuleIDPrefix starts the id of every vulnerability rule: vuln.<advisory id>,
// with an optional #qualifier.
const RuleIDPrefix = "vuln."

// Roles of a target.
const (
	// RoleRootCause is the function that holds the flaw.
	RoleRootCause = "root_cause"
	// RoleTrigger is a function callers use to reach it.
	RoleTrigger = "trigger"
)

// Target is a function an advisory marks as vulnerable, by graph function key.
// A C or C++ target names the function by its link name (C) or qualified
// name (C++, "(ns::Class).method" with an optional "#arity") and the file
// that defines it in the upstream repository, because a graph key depends on
// where the component's copy sits.
type Target struct {
	Function string
	Role     string
	// File is the path of the file that defines the function, relative to
	// the root of the upstream repository (lib/lz4.c). Set on C and C++
	// targets, empty otherwise.
	File string
	// The fields below are the generator's validation record (vuln_rules
	// internal/validate). They are optional; a target without them was not
	// checked against a graph.

	// AsGenerated is the symbol the model wrote before it was rewritten to
	// a graph key.
	AsGenerated string
	// Resolution is how the key was found: exact, normalized, lenient or
	// overloads.
	Resolution string
	// Unresolved marks a target the generator could not find in the graph
	// it validated against; its card is partial (fail-closed).
	Unresolved bool
	// Reason says why a target is unresolved: package_not_in_graph,
	// symbol_not_found, ambiguous or resolved_in_other_package.
	Reason string
}

// Provenance records where a card came from and how far it was checked.
type Provenance struct {
	Generator        string
	Model            string
	AdvisoryModified string
	FixCommits       []string
	// ValidatedAgainst is the purl@version of the graph the targets were
	// resolved against when the card was made; empty when none was.
	ValidatedAgainst string
	Confidence       string
	// Partial says some targets the generator found did not resolve to a
	// function: the card may miss part of the flaw, so no analysis of it may
	// conclude that the code is unreachable.
	Partial bool
	// Unvalidated says no graph was available to check the targets.
	Unvalidated bool
	// GitRanges are the advisory's GIT ranges the affected versions were
	// classified from, kept as provenance (C and C++ cards).
	GitRanges []GitRange
	// NoSink, when set, says the advisory was analysed and has no
	// function-level sink (a dependency bump, a build or configuration
	// change), and why. Such a card has no targets and is reported
	// NotAnalyzed with ReasonNoSink.
	NoSink string
}

// GitRange is one OSV GIT range of an advisory: the repository and its
// commit events. A range may carry several events of a kind (OSV merges the
// ranges of one repository), so each is a list; the card may write a single
// commit as a plain string.
type GitRange struct {
	Repo         string
	Introduced   []string
	Fixed        []string
	LastAffected []string
	Limit        []string
}

// Card is one advisory.
type Card struct {
	// RuleID is the rule's id in its card file (vuln.<Advisory>).
	RuleID string
	// Advisory is the advisory id (GHSA-..., GO-..., PYSEC-...).
	Advisory string
	Aliases  []string
	// PURL names the package without a version.
	PURL     string
	Severity string
	Message  string
	Affected affected.Affected
	Targets  []Target
	// Conditions is nil when the flaw is exploitable whenever a target runs.
	Conditions *Condition
	Provenance Provenance
	// File is the card file, relative to the cards directory.
	File string
}

// CardError is a card that failed validation: which rule, in which file, and
// where in the rule.
type CardError struct {
	Rule string
	File string
	Err  error
}

func (e *CardError) Error() string {
	return fmt.Sprintf("%s: rule %s: %v", e.File, e.Rule, e.Err)
}

func (e *CardError) Unwrap() error { return e.Err }

// ParseCard reads and validates a card from a rules entry loaded with
// CardmatchOptions.
func ParseCard(rec cardmatch.RuleRecord) (*Card, error) {
	card, err := parseCard(rec)
	if err != nil {
		return nil, &CardError{Rule: rec.ID, File: rec.File, Err: err}
	}
	return card, nil
}

func parseCard(rec cardmatch.RuleRecord) (*Card, error) {
	if !strings.HasPrefix(rec.ID, RuleIDPrefix) || len(rec.ID) == len(RuleIDPrefix) {
		return nil, fmt.Errorf("rule id must be %s<advisory id>", RuleIDPrefix)
	}
	c := &Card{
		RuleID: rec.ID, PURL: rec.PURL, Severity: rec.Severity, Message: rec.Message, File: rec.File,
	}
	if rec.Pending != "" {
		return nil, errors.New("pending: a vulnerability rule without a card cannot be analyzed")
	}
	meta := rec.Metadata
	id, _ := meta["id"].(string)
	if id == "" {
		return nil, errAt(MetadataKey+".id", "the advisory id is required")
	}
	// An advisory that names several packages is one rule per package, told
	// apart by a #qualifier (vuln.GHSA-x#pkg-b): rule ids are unique.
	if want, _, _ := strings.Cut(strings.TrimPrefix(rec.ID, RuleIDPrefix), "#"); id != want {
		return nil, errAt(MetadataKey+".id", "%q does not match the rule id %q", id, rec.ID)
	}
	c.Advisory = id
	var err error
	if c.Aliases, err = stringList(MetadataKey+".aliases", meta["aliases"]); err != nil {
		return nil, err
	}
	if c.Provenance, err = parseProvenance(meta); err != nil {
		return nil, err
	}
	if c.PURL == "" {
		return nil, errAt("purl", "the package purl is required")
	}
	if strings.Contains(c.PURL, "@") {
		return nil, errAt("purl", "%q carries a version; versions belong in affected", c.PURL)
	}
	if c.Affected, err = parseAffected("affected", rec.Extra["affected"]); err != nil {
		return nil, err
	}
	if v, ok := rec.Extra["versions"]; ok && v != nil {
		// The classified universe of an ecosystem without a version
		// ordering (pkg:github): a version in it the affected list does not
		// name is not affected; one outside it is unknown.
		if c.Affected.Universe, err = versionList("versions", v); err != nil {
			return nil, err
		}
		if len(c.Affected.Universe) == 0 {
			return nil, errAt("versions", "want at least one version")
		}
	}
	if c.Targets, err = parseTargets("targets", rec.Extra["targets"]); err != nil {
		return nil, err
	}
	for _, t := range c.Targets {
		if t.Unresolved {
			// A target the generator could not place in the graph may be
			// the one that reaches; never let the card prove unreachable.
			c.Provenance.Partial = true
		}
	}
	if c.Provenance.NoSink != "" && len(c.Targets) > 0 {
		return nil, errAt(MetadataKey+".no_sink", "a card with no sink has no targets")
	}
	if len(c.Targets) == 0 && !c.Provenance.Partial && c.Provenance.NoSink == "" {
		return nil, errAt("targets", "at least one target, or %s.partial: true, or %s.no_sink", MetadataKey, MetadataKey)
	}
	if v, ok := rec.Extra["conditions"]; ok && v != nil {
		cond, err := parseCondition("conditions", v)
		if err != nil {
			return nil, err
		}
		if ecosystemOf(c.PURL) != affected.NPM {
			_, args := cond.leaves()
			for _, a := range args {
				if a.Property != "" {
					return nil, errAt("conditions", "arg_value.property requires npm")
				}
			}
		}
		c.Conditions = &cond
	}
	return c, nil
}

func parseProvenance(meta map[string]any) (Provenance, error) {
	var p Provenance
	str := func(key string) (string, error) {
		v, ok := meta[key]
		if !ok || v == nil {
			return "", nil
		}
		s, ok := v.(string)
		if !ok {
			return "", errAt(MetadataKey+"."+key, "want a string, got %s", describe(v))
		}
		return s, nil
	}
	boolean := func(key string) (bool, error) {
		v, ok := meta[key]
		if !ok || v == nil {
			return false, nil
		}
		b, ok := v.(bool)
		if !ok {
			return false, errAt(MetadataKey+"."+key, "want true or false, got %s", describe(v))
		}
		return b, nil
	}
	var err error
	for key, dst := range map[string]*string{
		"generator": &p.Generator, "model": &p.Model, "advisory_modified": &p.AdvisoryModified,
		"validated_against": &p.ValidatedAgainst, "confidence": &p.Confidence, "no_sink": &p.NoSink,
	} {
		if *dst, err = str(key); err != nil {
			return p, err
		}
	}
	if p.Partial, err = boolean("partial"); err != nil {
		return p, err
	}
	if p.Unvalidated, err = boolean("unvalidated"); err != nil {
		return p, err
	}
	if p.FixCommits, err = stringList(MetadataKey+".fix_commits", meta["fix_commits"]); err != nil {
		return p, err
	}
	if p.GitRanges, err = parseGitRanges(MetadataKey+".git_ranges", meta["git_ranges"]); err != nil {
		return p, err
	}
	return p, nil
}

// versionList reads a list of versions. Each must be a quoted string: a
// bare 1.10 is a float in YAML and reads back as 1.1.
func versionList(path string, v any) ([]string, error) {
	list, ok := v.([]any)
	if !ok {
		return nil, errAt(path, "want a list, got %s", describe(v))
	}
	out := make([]string, len(list))
	for i, item := range list {
		s, ok := item.(string)
		if !ok || strings.TrimSpace(s) == "" {
			return nil, errAt(fmt.Sprintf("%s[%d]", path, i), "want a quoted version string, got %s", describe(item))
		}
		out[i] = strings.TrimSpace(s)
	}
	return out, nil
}

var gitRangeKeys = []string{"repo", "introduced", "fixed", "last_affected", "limit"}

// parseGitRanges reads the provenance list of GIT ranges: mappings of repo
// and commit events, every value a string.
func parseGitRanges(path string, v any) ([]GitRange, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errAt(path, "want a list, got %s", describe(v))
	}
	out := make([]GitRange, 0, len(list))
	for i, item := range list {
		p := fmt.Sprintf("%s[%d]", path, i)
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errAt(p, "want a mapping, got %s", describe(item))
		}
		fields := map[string][]string{}
		for key, val := range m {
			if !slices.Contains(gitRangeKeys, key) {
				return nil, errAt(p+"."+key, "unknown key: want %s", strings.Join(gitRangeKeys, ", "))
			}
			commits, ok := gitRangeCommits(val)
			if !ok || (key == "repo" && len(commits) > 1) {
				want := "a string or a list of strings"
				if key == "repo" {
					want = "a string"
				}
				return nil, errAt(p+"."+key, "want %s, got %s", want, describe(val))
			}
			fields[key] = commits
		}
		if len(fields["repo"]) == 0 || fields["repo"][0] == "" {
			return nil, errAt(p+".repo", "the repository is required")
		}
		out = append(out, GitRange{Repo: fields["repo"][0], Introduced: fields["introduced"], Fixed: fields["fixed"],
			LastAffected: fields["last_affected"], Limit: fields["limit"]})
	}
	return out, nil
}

// gitRangeCommits reads one git range field: a string, or a list of strings
// (the vuln_rules generator writes every event kind as a list).
func gitRangeCommits(v any) ([]string, bool) {
	switch x := v.(type) {
	case string:
		return []string{x}, true
	case []any:
		out := make([]string, 0, len(x))
		for _, item := range x {
			s, ok := item.(string)
			if !ok {
				return nil, false
			}
			out = append(out, s)
		}
		return out, true
	}
	return nil, false
}

var affectedItemKeys = map[string]bool{"type": true, "introduced": true, "fixed": true, "last_affected": true, "limit": true, "events": true, "versions": true}

// parseAffected reads the card's affected list. An item is an interval
// ({introduced, fixed | last_affected | limit}, type optional, ECOSYSTEM when
// absent), an OSV range ({type, events}), or {versions: [...]}.
func parseAffected(path string, v any) (affected.Affected, error) {
	var out affected.Affected
	list, ok := v.([]any)
	if !ok || len(list) == 0 {
		return out, errAt(path, "want a non-empty list of intervals")
	}
	for i, item := range list {
		p := fmt.Sprintf("%s[%d]", path, i)
		m, ok := item.(map[string]any)
		if !ok {
			return out, errAt(p, "want a mapping, got %s", describe(item))
		}
		for key := range m {
			if !affectedItemKeys[key] {
				return out, errAt(p+"."+key, "unknown key: want type, introduced, fixed, last_affected, limit, events or versions")
			}
		}
		if vs, has := m["versions"]; has {
			if len(m) != 1 {
				return out, errAt(p, "versions stands alone")
			}
			versions, err := versionList(p+".versions", vs)
			if err != nil {
				return out, err
			}
			if len(versions) == 0 {
				return out, errAt(p+".versions", "want at least one version")
			}
			out.Versions = append(out.Versions, versions...)
			continue
		}
		r, err := parseRange(p, m)
		if err != nil {
			return out, err
		}
		out.Ranges = append(out.Ranges, r)
	}
	return out, nil
}

func parseRange(path string, m map[string]any) (affected.Range, error) {
	r := affected.Range{Type: affected.TypeEcosystem}
	if t, has := m["type"]; has {
		s, ok := t.(string)
		if !ok {
			return r, errAt(path+".type", "want a string, got %s", describe(t))
		}
		r.Type = strings.ToUpper(s)
	}
	if evs, has := m["events"]; has {
		list, ok := evs.([]any)
		if !ok {
			return r, errAt(path+".events", "want a list, got %s", describe(evs))
		}
		for i, item := range list {
			em, ok := item.(map[string]any)
			if !ok {
				return r, errAt(fmt.Sprintf("%s.events[%d]", path, i), "want a mapping, got %s", describe(item))
			}
			e, err := parseEvent(fmt.Sprintf("%s.events[%d]", path, i), em)
			if err != nil {
				return r, err
			}
			r.Events = append(r.Events, e)
		}
	} else {
		for _, key := range []string{"introduced", "fixed", "last_affected", "limit"} {
			if _, has := m[key]; !has {
				continue
			}
			e, err := parseEvent(path, map[string]any{key: m[key]})
			if err != nil {
				return r, err
			}
			r.Events = append(r.Events, e)
		}
	}
	if err := r.Validate(); err != nil {
		return r, errAt(path, "%v", err)
	}
	return r, nil
}

func parseEvent(path string, m map[string]any) (affected.Event, error) {
	var e affected.Event
	if len(m) != 1 {
		return e, errAt(path, "an event has exactly one of introduced, fixed, last_affected, limit")
	}
	for key, v := range m {
		// A bare number such as 5.4 is a float in YAML and loses its spelling,
		// so versions must be quoted strings.
		s, ok := v.(string)
		if !ok || s == "" {
			return e, errAt(path+"."+key, "want a quoted version string, got %s", describe(v))
		}
		switch key {
		case "introduced":
			e.Introduced = s
		case "fixed":
			e.Fixed = s
		case "last_affected":
			e.LastAffected = s
		case "limit":
			e.Limit = s
		default:
			return e, errAt(path+"."+key, "unknown event")
		}
	}
	return e, nil
}

func parseTargets(path string, v any) ([]Target, error) {
	if v == nil {
		return nil, nil
	}
	list, ok := v.([]any)
	if !ok {
		return nil, errAt(path, "want a list, got %s", describe(v))
	}
	seen := map[string]bool{}
	out := make([]Target, 0, len(list))
	for i, item := range list {
		p := fmt.Sprintf("%s[%d]", path, i)
		m, ok := item.(map[string]any)
		if !ok {
			return nil, errAt(p, "want a mapping with function and role, got %s", describe(item))
		}
		for key := range m {
			if !targetKeys[key] {
				return nil, errAt(p+"."+key, "unknown key: want function, file, role, as_generated, resolution, resolved, reason or candidates")
			}
		}
		fn, _ := m["function"].(string)
		if fn == "" {
			return nil, errAt(p+".function", "want a function key")
		}
		role, _ := m["role"].(string)
		if role != RoleRootCause && role != RoleTrigger {
			return nil, errAt(p+".role", "want %s or %s, got %q", RoleRootCause, RoleTrigger, role)
		}
		file, isString := m["file"].(string)
		if _, has := m["file"]; has && (!isString || file == "") {
			return nil, errAt(p+".file", "want a file path, got %s", describe(m["file"]))
		}
		// Two C statics of one name in two files are two targets.
		id := fn + "\x00" + file
		if seen[id] {
			return nil, errAt(p+".function", "%q is listed twice", fn)
		}
		seen[id] = true
		t := Target{Function: fn, Role: role, File: file}
		t.AsGenerated, _ = m["as_generated"].(string)
		t.Resolution, _ = m["resolution"].(string)
		t.Reason, _ = m["reason"].(string)
		if r, present := m["resolved"]; present {
			b, ok := r.(bool)
			if !ok {
				return nil, errAt(p+".resolved", "want true or false, got %s", describe(r))
			}
			t.Unresolved = !b
		}
		out = append(out, t)
	}
	return out, nil
}

// targetKeys are the keys a target mapping may carry.
var targetKeys = map[string]bool{
	"function": true, "file": true, "role": true, "as_generated": true, "resolution": true,
	"resolved": true, "reason": true, "candidates": true,
}

// CardmatchOptions are the cardmatch options vulnerability cards load with.
func CardmatchOptions() cardmatch.Options {
	return cardmatch.Options{
		MetadataKey:   MetadataKey,
		ExtraRuleKeys: []string{"affected", "versions", "targets", "conditions"},
		ParallelLoad:  true,
	}
}

// CardSet is the cards of a cards directory.
type CardSet struct {
	// Cards are the valid cards, in file order.
	Cards []*Card
	// Invalid are the cards that failed validation. They are not analyzed:
	// a dependency whose only card is invalid has no card, which is
	// not_analyzed, never unreachable.
	Invalid []*CardError
	// Matcher is the cardmatch assets of the same files, for callers that run
	// the cards' site and call cards on a fragment.
	Matcher *cardmatch.Assets
}

// LoadDir loads the v3 card files under dir. A file cardmatch cannot read is
// an error; a rule that is not a valid vulnerability card is reported in
// Invalid and the others still load. A second card with the advisory id of an
// earlier one for the same package is a duplicate and invalid.
func LoadDir(dir string) (*CardSet, error) {
	return loadDir(dir, CardmatchOptions())
}

// LoadDirForLanguages skips unrelated language trees in the release layout.
// Keep loose files and unrecognized layouts. With no languages, or if the
// selection has no usable rules, retain LoadDir's full validation.
func LoadDirForLanguages(dir string, languages []string) (*CardSet, error) {
	if len(languages) == 0 {
		return LoadDir(dir)
	}
	opts := CardmatchOptions()
	skipped := false
	opts.SkipCardDir = func(rel string) bool {
		rel = strings.TrimPrefix(rel, "cards/")
		switch rel {
		case "go/golang", "java/maven", "javascript/npm", "python/pypi", "rust/cargo",
			"ruby/gem", "csharp/nuget", "c/github", "cpp/github":
			lang, _, _ := strings.Cut(rel, "/")
			if !slices.Contains(languages, lang) {
				skipped = true
				return true
			}
		}
		return false
	}
	set, err := loadDir(dir, opts)
	if skipped && (err != nil || len(set.Cards) == 0) {
		return LoadDir(dir)
	}
	return set, err
}

func loadDir(dir string, opts cardmatch.Options) (*CardSet, error) {
	assets, err := cardmatch.Load("", dir, "", opts)
	if err != nil {
		return nil, err
	}
	set := &CardSet{Matcher: assets}
	type key struct{ purl, advisory string }
	first := map[key]int{}
	for _, rec := range assets.Rules() {
		card, err := ParseCard(rec)
		if err != nil {
			var ce *CardError
			errors.As(err, &ce)
			set.Invalid = append(set.Invalid, ce)
			continue
		}
		k := key{card.PURL, card.Advisory}
		if i, dup := first[k]; dup {
			set.Invalid = append(set.Invalid, &CardError{Rule: card.RuleID, File: card.File,
				Err: fmt.Errorf("advisory %s of %s is already defined by %s", card.Advisory, card.PURL, set.Cards[i].File)})
			continue
		}
		first[k] = len(set.Cards)
		set.Cards = append(set.Cards, card)
	}
	return set, nil
}

// ForPurl returns the cards of a package, by advisory id. purl is versionless.
func (s *CardSet) ForPurl(purl string) []*Card {
	var out []*Card
	for _, c := range s.Cards {
		if c.PURL == purl {
			out = append(out, c)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Advisory < out[j].Advisory })
	return out
}
