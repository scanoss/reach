// Copyright (C) 2026 SCANOSS.COM
// SPDX-License-Identifier: MIT

package vulnreach

import (
	"context"
	"fmt"
	"strings"

	"github.com/Masterminds/semver/v3"

	"github.com/scanoss/reach/appreach"
	gf "github.com/scanoss/reach/graphfrag"
)

// RequestSchemaVersion is the version of the application request and response
// bodies. A request naming another version is refused.
const RequestSchemaVersion = "1"

// MaxChainsHigh is the upper bound of max_chains_per_advisory.
const MaxChainsHigh = 128

// InfoCode is the outcome carried in the response envelope and in each
// dependency. Its values are those of the crypto reachability contract.
type InfoCode string

// The info codes of an application response.
const (
	InfoReady             InfoCode = "READY"
	InfoNoInfo            InfoCode = "NO_INFO"
	InfoInvalidRequest    InfoCode = "INVALID_REQUEST"
	InfoUnsupportedSchema InfoCode = "UNSUPPORTED_SCHEMA"
)

// StatusEnvelope is the status object present in every response: status is
// "SUCCESS" for every 200 response; info_code tells what was computed.
type StatusEnvelope struct {
	Status  string `json:"status"`
	Message string `json:"message,omitempty"`
}

// OKStatus is the status object of a 200 response with outcome code.
func OKStatus(code InfoCode) StatusEnvelope {
	msg := "Request processed"
	if code == InfoReady {
		msg = "Reachability computed"
	}
	return StatusEnvelope{Status: "SUCCESS", Message: msg}
}

// Request is a decoded application request.
type Request struct {
	SchemaVersion string                `json:"schema_version"`
	Dependencies  []appreach.Dependency `json:"dependencies"`
	// CallSites is the application's graph-fragment document; only its calls
	// into dependencies are read.
	CallSites         *gf.GraphFragmentExport `json:"call_sites"`
	IncludeCallChains bool                    `json:"include_call_chains,omitempty"`
	// MaxChainsPerAdvisory caps the chains kept per advisory: 0 is
	// DefaultMaxChains, at most MaxChainsHigh.
	MaxChainsPerAdvisory int `json:"max_chains_per_advisory,omitempty"`
	// KnownAdvisories are advisory ids or aliases the client knows affect a
	// dependency, keyed by its purl (versioned or not). One without a card is
	// answered not_analyzed/no_card. A purl that is not in dependencies
	// rejects the request.
	KnownAdvisories map[string][]string `json:"known_advisories,omitempty"`
}

// DependencyDTO is one dependency of the application and its verdicts.
type DependencyDTO struct {
	Purl    string `json:"purl"`
	Version string `json:"version"`
	Direct  bool   `json:"direct"`
	// InfoCode is READY when the dependency had a graph; NO_INFO when it had
	// none, and the client then answers that dependency locally.
	InfoCode           InfoCode             `json:"info_code"`
	InfoMessage        string               `json:"info_message,omitempty"`
	Advisories         []AdvisoryVerdict    `json:"advisories"`
	NotAffectedVersion []NotAffectedVersion `json:"not_affected_version,omitempty"`
}

// Response is the application response envelope.
type Response struct {
	SchemaVersion string `json:"schema_version"`
	// VulnRulesVersion is the version of the vuln cards served; the caller sets it.
	VulnRulesVersion string          `json:"vuln_rules_version,omitempty"`
	Dependencies     []DependencyDTO `json:"dependencies,omitempty"`
	Summary          Summary         `json:"summary"`
	InfoCode         InfoCode        `json:"info_code"`
	InfoMessage      string          `json:"info_message,omitempty"`
	Status           StatusEnvelope  `json:"status"`
}

// ErrorResponse is the envelope of a request that produced no verdicts.
func ErrorResponse(code InfoCode, msg string) Response {
	return Response{SchemaVersion: RequestSchemaVersion, Summary: Summary{}, InfoCode: code, InfoMessage: msg, Status: OKStatus(code)}
}

// Plan is a validated request.
type Plan struct {
	Request Request
	Pins    appreach.Pins
	// Keys are the pinned components in request order: the graphs to load.
	Keys   []ComponentKey
	Limits appreach.Limits
	known  map[ComponentKey][]string
}

// NewPlan validates req against limits (zero is appreach.DefaultLimits). A
// rejected request returns the response to answer with instead of a plan.
func NewPlan(req Request, limits appreach.Limits) (*Plan, *Response) {
	reject := func(code InfoCode, msg string) (*Plan, *Response) {
		resp := ErrorResponse(code, msg)
		return nil, &resp
	}
	if limits == (appreach.Limits{}) {
		limits = appreach.DefaultLimits
	}
	if req.SchemaVersion != RequestSchemaVersion {
		return reject(InfoInvalidRequest, fmt.Sprintf("schema_version: must be %q", RequestSchemaVersion))
	}
	pins, err := appreach.ParseDependencies(req.Dependencies, limits)
	if err != nil {
		return reject(InfoInvalidRequest, err.Error())
	}
	if req.CallSites == nil {
		return reject(InfoInvalidRequest, "call_sites: required")
	}
	if !graphSchemaSupported(req.CallSites.SchemaVersion, gf.NewestSchemaVersion) {
		return reject(InfoUnsupportedSchema, fmt.Sprintf("call_sites: unsupported graph fragment schema version %q (supports up to %q)", req.CallSites.SchemaVersion, gf.NewestSchemaVersion))
	}
	if n := len(req.CallSites.ExternalCalls); n > limits.MaxCallSites {
		return reject(InfoInvalidRequest, fmt.Sprintf("call_sites: %d external calls, at most %d", n, limits.MaxCallSites))
	}
	if n := req.MaxChainsPerAdvisory; n < 0 || n > MaxChainsHigh {
		return reject(InfoInvalidRequest, fmt.Sprintf("max_chains_per_advisory must be 0 (default %d) or in [1, %d]", DefaultMaxChains, MaxChainsHigh))
	}
	known := map[ComponentKey][]string{}
	for purl, ids := range req.KnownAdvisories {
		key, ok := pins.Key(purl)
		if !ok {
			return reject(InfoInvalidRequest, fmt.Sprintf("known_advisories: %q is not in dependencies", purl))
		}
		known[key] = append(known[key], ids...)
	}
	return &Plan{Request: req, Pins: pins, Keys: pins.Keys(), Limits: limits, known: known}, nil
}

// RequestEdges returns the dependency edges the request names among the
// pinned closure, and whether any dependency named what it requires. When
// none did, the caller supplies the edges (EdgesFrom).
func (p *Plan) RequestEdges() (map[ComponentKey][]ComponentKey, bool) {
	return p.Pins.RequestEdges()
}

// EdgesFrom keeps, of the edges recorded elsewhere (each pinned version and
// the purls it depended on), those between pinned components.
func (p *Plan) EdgesFrom(recorded map[ComponentKey][]string) map[ComponentKey][]ComponentKey {
	return p.Pins.EdgesFrom(recorded)
}

// Run answers the request. fragments holds the pinned components that have a
// graph (a missing key is a dependency without one); edges are the edges among
// the pinned components, read only when no dependency carries requires
// (RequestEdges or EdgesFrom); cards are the cards to answer with.
func (p *Plan) Run(ctx context.Context, fragments map[ComponentKey]Fragment, edges map[ComponentKey][]ComponentKey, cards *CardSet) (Response, error) {
	report, err := Analyze(ctx, Input{
		Dependencies:    p.Request.Dependencies,
		Edges:           edges,
		Fragments:       fragments,
		CallSites:       p.Request.CallSites,
		Cards:           cards,
		KnownAdvisories: p.known,
		MaxChains:       p.Request.MaxChainsPerAdvisory,
		Limits:          p.Limits,
	})
	if err != nil {
		return Response{}, err
	}
	byPurl := make(map[string]*DependencyDTO, len(p.Keys))
	resp := Response{SchemaVersion: RequestSchemaVersion, Dependencies: make([]DependencyDTO, len(p.Keys)), Summary: report.Summary}
	ready := 0
	for i, key := range p.Keys {
		dto := &resp.Dependencies[i]
		*dto = DependencyDTO{Purl: key.Purl, Version: key.Version, Direct: p.Pins.Dep[key.Purl].Direct, Advisories: []AdvisoryVerdict{}}
		if _, ok := fragments[key]; ok {
			ready++
			dto.InfoCode = InfoReady
		} else {
			dto.InfoCode, dto.InfoMessage = InfoNoInfo, "no graph for this dependency; answer it locally"
		}
		byPurl[key.Purl] = dto
	}
	for _, v := range report.Verdicts {
		if !p.Request.IncludeCallChains {
			v.CallChains = nil
		}
		dto := byPurl[v.Purl]
		dto.Advisories = append(dto.Advisories, v)
	}
	for _, n := range report.NotAffectedVersion {
		dto := byPurl[n.Purl]
		dto.NotAffectedVersion = append(dto.NotAffectedVersion, n)
	}
	resp.InfoCode = InfoNoInfo
	if ready > 0 {
		resp.InfoCode = InfoReady
	}
	resp.InfoMessage = fmt.Sprintf("%d of %d dependencies have reachability data", ready, len(p.Keys))
	resp.Status = OKStatus(resp.InfoCode)
	return resp, nil
}

// graphSchemaSupported accepts got when it has supported's prefix and major
// version and is not newer.
func graphSchemaSupported(got, supported string) bool {
	split := func(raw string) (string, *semver.Version, error) {
		prefix, version := "", raw
		if i := strings.LastIndex(raw, "-"); i >= 0 {
			prefix, version = raw[:i+1], raw[i+1:]
		}
		v, err := semver.NewVersion(version)
		return prefix, v, err
	}
	gp, gv, gerr := split(got)
	sp, sv, serr := split(supported)
	return gerr == nil && serr == nil && gp == sp && gv.Major() == sv.Major() && !gv.GreaterThan(sv)
}
