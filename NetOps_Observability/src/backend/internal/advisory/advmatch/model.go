// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package advmatch is the per-tenant ADVISORY MATCH register: for every
// device of every tenant, which vendor advisories apply to the software it
// runs, kept in a table (migration 0084, FORCE-RLS tenant_iso) that is
// re-evaluated when the advisory corpus changes or a device's version
// changes, and written only on change.
//
// RCA framing: this is the exposure-evidence stage's ledger. It turns the
// corpus (internal/advisory/corpus, filled by internal/advisory/advsync) and
// the inventory's software versions into per-device exposure facts with an
// honest state; the security lane and the page read them. Exposure stays
// BACKGROUND evidence for the correlation engine (owner 2026-12-02) — nothing
// here feeds the engine directly.
//
// Honesty rules (§5g, owner 2026-12-02):
//   - every matched advisory is recorded, of every severity;
//   - a device with no version is UNASSESSED, never "not affected" — and a
//     device that WAS affected and loses its version moves to unassessed, it
//     is not cleared;
//   - a corpus that cannot be read changes nothing (an unreachable vendor or a
//     broken store never clears a match);
//   - feature predicates (is the vulnerable feature configured / exposed?)
//     come from an injected ExposureChecker (exposure.go,
//     internal/advisory/exposure): an affected row is affected_exposed or
//     affected_feature_not_configured only when a curated predicate read the
//     device; with no predicate or nothing to read it stays
//     affected_exposure_not_checked — never "not configured".
package advmatch

import (
	"strings"
	"time"
)

// Match states (the 0084 CHECK constraint carries the same set).
const (
	StateAffectedExposed              = "affected_exposed"
	StateAffectedFeatureNotConfigured = "affected_feature_not_configured"
	StateAffectedExposureNotChecked   = "affected_exposure_not_checked"
	StateNotAffected                  = "not_affected"
	StateUnassessed                   = "unassessed"
)

// ValidState reports whether s is a match state.
func ValidState(s string) bool {
	switch s {
	case StateAffectedExposed, StateAffectedFeatureNotConfigured, StateAffectedExposureNotChecked,
		StateNotAffected, StateUnassessed:
		return true
	}
	return false
}

// Affected reports whether s is one of the affected_* states.
func Affected(s string) bool { return strings.HasPrefix(s, "affected_") }

// Bounds on one row (it is persisted and rendered).
const (
	maxIDBytes      = 128
	maxTitleBytes   = 512
	maxURLBytes     = 2048
	maxReasonBytes  = 300
	maxCVEsPerRow   = 256
	maxVersionBytes = 64
)

// Key identifies one row.
type Key struct {
	TenantID   string
	DeviceID   string
	Source     string
	AdvisoryID string
}

// Match is one (device, advisory) row.
type Match struct {
	TenantID       string   `json:"-"`
	DeviceID       string   `json:"device_id"`
	Source         string   `json:"source"`
	AdvisoryID     string   `json:"advisory_id"`
	CVEs           []string `json:"cves"`
	State          string   `json:"state"`
	Reason         string   `json:"reason,omitempty"`
	MatchedVersion string   `json:"matched_version,omitempty"`
	Platform       string   `json:"platform,omitempty"`
	Severity       string   `json:"severity"`
	CVSS           float64  `json:"cvss"`
	KEV            bool     `json:"kev"`
	Critical       bool     `json:"critical"`
	Title          string   `json:"title,omitempty"`
	URL            string   `json:"url,omitempty"`
	// Exposure is how the exposure verdict was reached (method, predicate,
	// redacted evidence, the config version or show command read). Empty for
	// rows no check has touched.
	Exposure Exposure `json:"exposure"`
	// ExposureStale: the last re-check could not run (store/device error), so
	// the exposed / not-configured verdict shown is the previous one.
	ExposureStale bool      `json:"exposure_stale,omitempty"`
	FirstSeen     time.Time `json:"first_seen"`
	LastEvaluated time.Time `json:"last_evaluated"`
	UpdatedAt     time.Time `json:"updated_at"`
}

// Key returns the row's identity.
func (m Match) Key() Key {
	return Key{TenantID: m.TenantID, DeviceID: m.DeviceID, Source: m.Source, AdvisoryID: m.AdvisoryID}
}

// sameContent reports whether two rows carry the same facts (timestamps
// excluded) — the "write only on change" test.
func sameContent(a, b Match) bool {
	if a.State != b.State || a.Reason != b.Reason || a.MatchedVersion != b.MatchedVersion || a.Platform != b.Platform ||
		a.Severity != b.Severity || a.CVSS != b.CVSS || a.KEV != b.KEV || a.Critical != b.Critical ||
		a.Title != b.Title || a.URL != b.URL || len(a.CVEs) != len(b.CVEs) ||
		a.ExposureStale != b.ExposureStale || !sameExposure(a.Exposure, b.Exposure) {
		return false
	}
	for i := range a.CVEs {
		if a.CVEs[i] != b.CVEs[i] {
			return false
		}
	}
	return true
}

// clip bounds a string on a rune boundary.
func clip(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut]
}

// normalize bounds every field of a row before it is stored.
func normalize(m Match) Match {
	m.TenantID = NormTenant(m.TenantID)
	m.DeviceID = clip(m.DeviceID, maxIDBytes)
	m.Source = clip(m.Source, 64)
	m.AdvisoryID = clip(m.AdvisoryID, maxIDBytes)
	m.Reason = clip(m.Reason, maxReasonBytes)
	m.MatchedVersion = clip(m.MatchedVersion, maxVersionBytes)
	m.Platform = clip(m.Platform, 64)
	m.Severity = clip(strings.ToLower(m.Severity), 16)
	m.Title = clip(m.Title, maxTitleBytes)
	m.URL = clip(m.URL, maxURLBytes)
	if m.CVSS < 0 || m.CVSS > 10 {
		m.CVSS = 0
	}
	if len(m.CVEs) > maxCVEsPerRow {
		m.CVEs = m.CVEs[:maxCVEsPerRow]
	}
	if m.CVEs == nil {
		m.CVEs = []string{}
	}
	m.Exposure = normalizeExposure(m.Exposure)
	return m
}

// NormTenant folds a tenant id the way every other per-tenant store does
// (trimmed, lower-cased; "" is the default tenant).
func NormTenant(t string) string { return strings.ToLower(strings.TrimSpace(t)) }

// Principal is the caller's already-authorized scope (the configdrift
// convention): the tenant boundary plus the operator-visibility restriction.
type Principal struct {
	Tenant         string
	Cross          bool
	Subject        string
	Deny           bool
	ExcludeTenants []string
}

// Admits reports whether this principal may see rows owned by owner. It is
// the ONE read rule of this package, default-closed; both stores ask it.
func (p Principal) Admits(owner string) bool {
	if p.Deny {
		return false
	}
	o := NormTenant(owner)
	for _, x := range p.ExcludeTenants {
		if NormTenant(x) == o {
			return false
		}
	}
	return p.Cross || NormTenant(p.Tenant) == o
}

func (p Principal) hiddenTenants() []string {
	out := make([]string, 0, len(p.ExcludeTenants))
	for _, x := range p.ExcludeTenants {
		if n := NormTenant(x); n != "" {
			out = append(out, n)
		}
	}
	return out
}
