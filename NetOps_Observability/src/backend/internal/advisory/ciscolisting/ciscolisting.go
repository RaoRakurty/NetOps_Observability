// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package ciscolisting parses the JSON behind Cisco's public PSIRT
// publication listing (sec.cloudapps.cisco.com/security/center/
// publicationService.x — the endpoint the publicationListing.x page calls).
//
// It is ENRICHMENT ONLY. The endpoint is public and needs no credentials but
// is undocumented, so Cisco CSAF stays the primary, authoritative source. The
// listing contributes what CSAF lacks: Cisco's Security Impact Rating (SIR),
// the workarounds flag and the canonical advisory URL. The corpus joins it to
// CSAF advisories on the advisory identifier (case-insensitive) and a listing
// that fails to parse or is absent never drops or downgrades an advisory.
//
// The endpoint serves its JSON with Content-Type text/html, so Parse decides by
// the body alone (a JSON array of rows) and never by a header.
//
// Untrusted input (§3, §15): admitted through jsonguard, count-bounded, the URL
// kept only when it is https on a cisco.com host, the SIR folded onto a closed
// set, the HTML-bearing summary NOT carried at all.
package ciscolisting

import (
	"errors"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"netops/backend/internal/advisory/jsonguard"
)

// ErrInvalid — the response decoded but is not a publication list.
var ErrInvalid = errors.New("ciscolisting: invalid response")

const (
	maxBytes   = 32 << 20
	maxDepth   = 8
	maxEntries = 50_000
)

// SIR values (Cisco Security Impact Rating), normalized lower-case.
const (
	SIRCritical      = "critical"
	SIRHigh          = "high"
	SIRMedium        = "medium"
	SIRLow           = "low"
	SIRInformational = "informational"
)

// Publication is one listing row.
type Publication struct {
	Identifier     string // as published, e.g. cisco-sa-iosxe-tls-dos-TVgLDEZL
	Title          string
	Version        string
	FirstPublished string
	LastPublished  string
	URL            string // "" unless https on a cisco.com host
	SIR            string // one of the SIR* constants, or "" when unrecognized
	Workarounds    *bool  // nil when the row does not say Yes/No
	CVEs           []string
	BugIDs         []string
	Status         string
}

// Key is the case-insensitive join key for an advisory identifier.
func Key(identifier string) string { return strings.ToLower(strings.TrimSpace(identifier)) }

// Parse parses one publicationService.x response (a JSON array).
func Parse(data []byte) ([]Publication, error) {
	var raw []struct {
		Identifier     string `json:"identifier"`
		Title          string `json:"title"`
		Version        string `json:"version"`
		FirstPublished string `json:"firstPublished"`
		LastPublished  string `json:"lastPublished"`
		URL            string `json:"url"`
		Severity       string `json:"severity"`
		Workarounds    string `json:"workarounds"`
		CVE            string `json:"cve"`
		CiscoBugID     string `json:"ciscoBugId"`
		Status         string `json:"status"`
	}
	if err := jsonguard.Decode(data, maxBytes, maxDepth, &raw); err != nil {
		return nil, fmt.Errorf("ciscolisting: %w", err)
	}
	if raw == nil {
		return nil, fmt.Errorf("%w: not an array", ErrInvalid)
	}
	if len(raw) > maxEntries {
		return nil, fmt.Errorf("%w: %d rows > %d", ErrInvalid, len(raw), maxEntries)
	}
	out := make([]Publication, 0, len(raw))
	for _, r := range raw {
		id := strings.TrimSpace(r.Identifier)
		if id == "" || len(id) > 128 {
			continue
		}
		out = append(out, Publication{
			Identifier: id, Title: r.Title, Version: r.Version,
			FirstPublished: r.FirstPublished, LastPublished: r.LastPublished,
			URL: CanonicalURL(r.URL), SIR: NormalizeSIR(r.Severity),
			Workarounds: yesNo(r.Workarounds), CVEs: splitList(r.CVE), BugIDs: splitList(r.CiscoBugID),
			Status: r.Status,
		})
	}
	sort.SliceStable(out, func(i, j int) bool { return Key(out[i].Identifier) < Key(out[j].Identifier) })
	return out, nil
}

// Index keys publications by Key(identifier). On duplicates the row with the
// lexically greatest LastPublished wins.
func Index(pubs []Publication) map[string]Publication {
	out := make(map[string]Publication, len(pubs))
	for _, p := range pubs {
		k := Key(p.Identifier)
		if prev, ok := out[k]; ok && prev.LastPublished >= p.LastPublished {
			continue
		}
		out[k] = p
	}
	return out
}

// NormalizeSIR folds a listing severity onto the closed SIR set.
func NormalizeSIR(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return SIRCritical
	case "high":
		return SIRHigh
	case "medium":
		return SIRMedium
	case "low":
		return SIRLow
	case "informational", "info":
		return SIRInformational
	default:
		return ""
	}
}

// CanonicalURL returns u when it is an https URL on cisco.com or a subdomain,
// else "". A listing row must never be able to point an operator off-site.
func CanonicalURL(u string) string {
	p, err := url.Parse(strings.TrimSpace(u))
	if err != nil || p.Scheme != "https" || p.User != nil {
		return ""
	}
	h := strings.ToLower(p.Hostname())
	if h != "cisco.com" && !strings.HasSuffix(h, ".cisco.com") {
		return ""
	}
	return p.String()
}

func yesNo(s string) *bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "yes":
		v := true
		return &v
	case "no":
		v := false
		return &v
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" && len(out) < 256 {
			out = append(out, f)
		}
	}
	return out
}
