// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package kev parses the CISA Known Exploited Vulnerabilities catalog
// (known_exploited_vulnerabilities.json). The corpus joins it to advisories by
// CVE id: a KEV-listed CVE makes an advisory critical regardless of its CVSS
// (owner decision 2026-12-02). Untrusted input (§3): admitted through
// jsonguard, count-bounded, entries without a well-formed CVE id dropped.
package kev

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"netops/backend/internal/advisory/jsonguard"
)

// ErrInvalid — the catalog decoded but is not usable.
var ErrInvalid = errors.New("kev: invalid catalog")

const (
	maxCatalogBytes = 32 << 20 // the 2026-11 catalog is ~1.9 MB
	maxEntries      = 200_000
	maxDepth        = 8
)

// Catalog is the parsed KEV catalog.
type Catalog struct {
	Title          string
	CatalogVersion string
	DateReleased   string
	Entries        []Entry // sorted by CVE id
	Dropped        int     // entries refused for a malformed cveID
}

// Entry is one catalog vulnerability. Text fields are untrusted.
type Entry struct {
	CVEID                      string
	VendorProject              string
	Product                    string
	VulnerabilityName          string
	DateAdded                  string
	ShortDescription           string
	RequiredAction             string
	DueDate                    string
	KnownRansomwareCampaignUse string // "Known" | "Unknown"
}

// Parse parses a KEV catalog document.
func Parse(data []byte) (*Catalog, error) {
	var raw struct {
		Title           string `json:"title"`
		CatalogVersion  string `json:"catalogVersion"`
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVEID                      string `json:"cveID"`
			VendorProject              string `json:"vendorProject"`
			Product                    string `json:"product"`
			VulnerabilityName          string `json:"vulnerabilityName"`
			DateAdded                  string `json:"dateAdded"`
			ShortDescription           string `json:"shortDescription"`
			RequiredAction             string `json:"requiredAction"`
			DueDate                    string `json:"dueDate"`
			KnownRansomwareCampaignUse string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := jsonguard.Decode(data, maxCatalogBytes, maxDepth, &raw); err != nil {
		return nil, fmt.Errorf("kev: %w", err)
	}
	if raw.CatalogVersion == "" || raw.Vulnerabilities == nil {
		return nil, fmt.Errorf("%w: no catalogVersion / vulnerabilities", ErrInvalid)
	}
	if len(raw.Vulnerabilities) > maxEntries {
		return nil, fmt.Errorf("%w: %d entries > %d", ErrInvalid, len(raw.Vulnerabilities), maxEntries)
	}
	c := &Catalog{Title: raw.Title, CatalogVersion: raw.CatalogVersion, DateReleased: raw.DateReleased}
	for _, v := range raw.Vulnerabilities {
		id := NormalizeCVE(v.CVEID)
		if id == "" {
			c.Dropped++
			continue
		}
		c.Entries = append(c.Entries, Entry{
			CVEID: id, VendorProject: v.VendorProject, Product: v.Product,
			VulnerabilityName: v.VulnerabilityName, DateAdded: v.DateAdded,
			ShortDescription: v.ShortDescription, RequiredAction: v.RequiredAction,
			DueDate: v.DueDate, KnownRansomwareCampaignUse: v.KnownRansomwareCampaignUse,
		})
	}
	sort.Slice(c.Entries, func(i, j int) bool { return c.Entries[i].CVEID < c.Entries[j].CVEID })
	return c, nil
}

// Index returns the catalog keyed by normalized CVE id.
func (c *Catalog) Index() map[string]Entry {
	out := make(map[string]Entry, len(c.Entries))
	for _, e := range c.Entries {
		out[e.CVEID] = e
	}
	return out
}

// NormalizeCVE upper-cases and validates a CVE id ("CVE-YYYY-N{4,}"); it
// returns "" for anything else so a malformed id never joins.
func NormalizeCVE(s string) string {
	s = strings.ToUpper(strings.TrimSpace(s))
	if len(s) < 13 || len(s) > 32 || !strings.HasPrefix(s, "CVE-") || s[8] != '-' {
		return ""
	}
	for i, r := range s[4:] {
		if i == 4 {
			continue // the dash, checked above
		}
		if r < '0' || r > '9' {
			return ""
		}
	}
	return s
}
