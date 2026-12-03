// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package corpus is the LOCAL vendor-PSIRT advisory corpus: a normalized,
// vendor-agnostic advisory model built from the parsed feeds
// (internal/advisory/{csaf,cverecord}), enriched with the CISA KEV catalog
// (internal/advisory/kev) and Cisco's publication listing
// (internal/advisory/ciscolisting), persisted by a bounded, deterministic,
// file-backed Store, and matched OFFLINE by LocalProvider, which implements
// the advisory.VendorAdvisoryProvider seam.
//
// RCA framing: this is the exposure-evidence producer for the security lane's
// advisory stage — it turns "device X runs version V" into "device X is exposed
// to advisory A / CVE C" (or an honest UNASSESSED), which the lane emits as
// EvidenceClass "exposure" findings. It adds no network path: a later sync PR
// fills the Store; this package only builds, stores and matches.
//
// Honesty rules (§5g): a device with no version, a platform the corpus does
// not cover, or an empty corpus is UNASSESSED — never "not affected". Every
// matched advisory is reported, of every severity (owner decision 2026-12-02).
//
// Untrusted content (§3, §15): every text field that came from a vendor is an
// UntrustedText — bounded, control characters stripped, never interpreted. A
// consumer that renders it must escape it; nothing here ever feeds it to a
// model, a shell or a template.
package corpus

import (
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/ciscolisting"
	"netops/backend/internal/advisory/kev"
	"netops/backend/internal/secfindings"
	"netops/backend/internal/vuln"
)

// UntrustedText is vendor-supplied prose (titles, summaries, remediation
// text). It is DATA: bounded and stripped of control characters at build time,
// and never executed, templated or sent to a model as instructions.
type UntrustedText string

// Severity buckets (secfindings.Severity* values) plus Unknown for an advisory
// that publishes neither a vendor rating nor a CVSS score.
const (
	SeverityUnknown = "unknown"
)

// Severity bases — which input decided Advisory.Severity.
const (
	BasisVendorSIR       = "vendor-sir"       // Cisco Security Impact Rating (publication listing)
	BasisVendorAggregate = "vendor-aggregate" // CSAF document.aggregate_severity
	BasisCVSS            = "cvss"             // highest CVSS base score in the document
	BasisNone            = "none"
)

// Critical reasons (owner decision 2026-12-02: critical = vendor CVSS ≥ 9.0,
// CISA KEV, or — for Cisco — SIR Critical).
const (
	ReasonVendorCritical = "vendor-rating-critical"
	ReasonCVSS9          = "cvss>=9.0"
	ReasonKEV            = "cisa-kev"
)

// Integrity states.
const (
	DigestVerified     = "verified"      // the published .sha512 matched
	DigestNotPublished = "not-published" // the source publishes no digest
	// SignatureNotVerified is the ONLY signature state in this build: no
	// OpenPGP implementation is allowlisted (§6), so signatures are recorded
	// as not verified rather than pretended.
	SignatureNotVerified = "not verified"
)

// Bounds on one normalized advisory (it is persisted and re-read, so it is
// bounded independently of the parser limits).
const (
	maxTitleBytes       = 512
	maxSummaryBytes     = 2_048
	maxRemediationBytes = 4_096
	maxRemediations     = 64
	maxHardware         = 64
	maxVersionsPerPlat  = 20_000
	maxRangesPerPlat    = 1_024
	maxURLBytes         = 2_048
)

// Advisory is one normalized vendor advisory (one CSAF document, or one CVE
// record).
type Advisory struct {
	Source    string        `json:"source"` // an advisory.Source* corpus id
	ID        string        `json:"id"`     // as published (case preserved)
	Revision  string        `json:"revision,omitempty"`
	Updated   string        `json:"updated,omitempty"`
	Published string        `json:"published,omitempty"`
	Title     UntrustedText `json:"title,omitempty"`
	Summary   UntrustedText `json:"summary,omitempty"`
	URL       string        `json:"url,omitempty"`
	Publisher string        `json:"publisher,omitempty"`

	// Severity is the bucket (secfindings.Severity* or SeverityUnknown);
	// SeverityBasis says which input decided it.
	Severity      string `json:"severity"`
	SeverityBasis string `json:"severity_basis"`
	// VendorRating is the vendor's own rating when one is published (Cisco SIR,
	// lower-case); AggregateSeverity is CSAF's document.aggregate_severity.
	VendorRating      string  `json:"vendor_rating,omitempty"`
	AggregateSeverity string  `json:"aggregate_severity,omitempty"`
	MaxCVSS           float64 `json:"max_cvss"`
	CVSSVersion       string  `json:"cvss_version,omitempty"`
	KEV               bool    `json:"kev"`
	// KEVCatalog is the KEV catalogVersion the KEV flags were joined from;
	// "" means no catalog was joined (the flags are then not authoritative).
	KEVCatalog      string   `json:"kev_catalog,omitempty"`
	Critical        bool     `json:"critical"`
	CriticalReasons []string `json:"critical_reasons,omitempty"`
	Workarounds     *bool    `json:"workarounds,omitempty"`

	CVEs            []string        `json:"cves"`
	Vulnerabilities []Vulnerability `json:"vulnerabilities"`
	Remediations    []Remediation   `json:"remediations,omitempty"`
	Integrity       Integrity       `json:"integrity"`
}

// Vulnerability is one CVE (or, for a CVE-less advisory, the advisory id)
// within an advisory, with the platforms it affects.
type Vulnerability struct {
	CVE          string        `json:"cve"`
	Title        UntrustedText `json:"title,omitempty"`
	CVSS         float64       `json:"cvss"`
	CVSSVersion  string        `json:"cvss_version,omitempty"`
	KEV          bool          `json:"kev"`
	KEVDateAdded string        `json:"kev_date_added,omitempty"`
	Platforms    []Platform    `json:"platforms"`
}

// Platform is one affected product, keyed by its normalized platform key (the
// vuln.NormProduct space the vendor profiles use: iosxe, nxos, junos, panos…).
// Affected versions are an exact set (Cisco) and/or ranges (Junos, FortiOS,
// PAN-OS); NotAffected entries carve exceptions out of the ranges.
type Platform struct {
	Key                 string   `json:"key"`
	Vendor              string   `json:"vendor,omitempty"`
	Product             string   `json:"product"`
	Versions            []string `json:"versions,omitempty"`
	Ranges              []Range  `json:"ranges,omitempty"`
	AllVersions         bool     `json:"all_versions,omitempty"`
	NotAffectedVersions []string `json:"not_affected_versions,omitempty"`
	NotAffected         []Range  `json:"not_affected,omitempty"`
	Fixed               []string `json:"fixed,omitempty"`
	Hardware            []string `json:"hardware,omitempty"`
	// Unparsed holds affected-version expressions the corpus could not
	// interpret. A device on this platform that matches nothing else is then
	// UNASSESSED for the advisory, never "not affected".
	Unparsed []string `json:"unparsed,omitempty"`
}

// Range is one affected-version interval. Prefix restricts to a release train
// ("7.0" = every 7.0.x); the four bounds follow NVD cpeMatch semantics.
type Range struct {
	Prefix    string `json:"prefix,omitempty"`
	StartIncl string `json:"start_incl,omitempty"`
	StartExcl string `json:"start_excl,omitempty"`
	EndIncl   string `json:"end_incl,omitempty"`
	EndExcl   string `json:"end_excl,omitempty"`
}

// Remediation is one fix / workaround / mitigation. Text is untrusted.
type Remediation struct {
	Category  string        `json:"category"` // vendor_fix | workaround | mitigation | …
	Text      UntrustedText `json:"text,omitempty"`
	URL       string        `json:"url,omitempty"`
	CVEs      []string      `json:"cves,omitempty"`
	Platforms []string      `json:"platforms,omitempty"`
}

// Integrity records what was checked about the source document.
type Integrity struct {
	SHA512         string `json:"sha512,omitempty"`
	DigestState    string `json:"digest_state"`
	SignatureState string `json:"signature_state"`
}

// IsCritical reports the owner's critical classification and its reasons.
func IsCritical(a *Advisory) (bool, []string) {
	var reasons []string
	if a.VendorRating == ciscolisting.SIRCritical || strings.EqualFold(a.AggregateSeverity, "critical") {
		reasons = append(reasons, ReasonVendorCritical)
	}
	if a.MaxCVSS >= 9.0 {
		reasons = append(reasons, ReasonCVSS9)
	}
	if a.KEV {
		reasons = append(reasons, ReasonKEV)
	}
	return len(reasons) > 0, reasons
}

// cvssBucket maps a CVSS base score onto a severity bucket (CVSS v3/v4
// qualitative scale).
func cvssBucket(s float64) string {
	switch {
	case s >= 9.0:
		return secfindings.SeverityCritical
	case s >= 7.0:
		return secfindings.SeverityHigh
	case s >= 4.0:
		return secfindings.SeverityMedium
	case s > 0:
		return secfindings.SeverityLow
	default:
		return secfindings.SeverityInfo
	}
}

func ratingBucket(r string) string {
	switch strings.ToLower(strings.TrimSpace(r)) {
	case "critical":
		return secfindings.SeverityCritical
	case "high", "important":
		return secfindings.SeverityHigh
	case "medium", "moderate":
		return secfindings.SeverityMedium
	case "low":
		return secfindings.SeverityLow
	case "informational", "info", "none":
		return secfindings.SeverityInfo
	}
	return ""
}

// finalize recomputes every derived field and puts the record in canonical
// (deterministic) order. Builders and enrichers call it last.
func finalize(a *Advisory) {
	a.MaxCVSS, a.CVSSVersion, a.KEV = 0, "", false
	cves := map[string]bool{}
	sort.SliceStable(a.Vulnerabilities, func(i, j int) bool { return a.Vulnerabilities[i].CVE < a.Vulnerabilities[j].CVE })
	for i := range a.Vulnerabilities {
		v := &a.Vulnerabilities[i]
		if v.CVSS > a.MaxCVSS {
			a.MaxCVSS, a.CVSSVersion = v.CVSS, v.CVSSVersion
		}
		if v.KEV {
			a.KEV = true
		}
		if id := kev.NormalizeCVE(v.CVE); id != "" {
			cves[id] = true
		}
		sort.SliceStable(v.Platforms, func(x, y int) bool { return v.Platforms[x].Key < v.Platforms[y].Key })
		for j := range v.Platforms {
			canonPlatform(&v.Platforms[j])
		}
	}
	a.CVEs = sortedKeys(cves)
	switch {
	case ratingBucket(a.VendorRating) != "":
		a.Severity, a.SeverityBasis = ratingBucket(a.VendorRating), BasisVendorSIR
	case ratingBucket(a.AggregateSeverity) != "":
		a.Severity, a.SeverityBasis = ratingBucket(a.AggregateSeverity), BasisVendorAggregate
	case a.MaxCVSS > 0:
		a.Severity, a.SeverityBasis = cvssBucket(a.MaxCVSS), BasisCVSS
	default:
		a.Severity, a.SeverityBasis = SeverityUnknown, BasisNone
	}
	a.Critical, a.CriticalReasons = IsCritical(a)
	sort.SliceStable(a.Remediations, func(i, j int) bool {
		x, y := a.Remediations[i], a.Remediations[j]
		if x.Category != y.Category {
			return x.Category < y.Category
		}
		return x.Text < y.Text
	})
	for i := range a.Remediations {
		a.Remediations[i].CVEs = dedupSorted(a.Remediations[i].CVEs)
		a.Remediations[i].Platforms = dedupSorted(a.Remediations[i].Platforms)
	}
	if a.Integrity.SignatureState == "" {
		a.Integrity.SignatureState = SignatureNotVerified
	}
	if a.Integrity.DigestState == "" {
		a.Integrity.DigestState = DigestNotPublished
	}
}

func canonPlatform(p *Platform) {
	p.Versions = dedupVersions(p.Versions)
	p.NotAffectedVersions = dedupVersions(p.NotAffectedVersions)
	p.Fixed = dedupVersions(p.Fixed)
	p.Hardware = dedupSorted(p.Hardware)
	p.Unparsed = dedupSorted(p.Unparsed)
	p.Ranges = dedupRanges(p.Ranges)
	p.NotAffected = dedupRanges(p.NotAffected)
}

// dedupVersions de-duplicates by version key (so 17.03.02a and 17.3.2a are one
// entry, the first spelling kept) and sorts in release order.
func dedupVersions(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(in))
	for _, v := range in {
		k := VersionKey(v)
		if k == "" || seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, strings.TrimSpace(v))
	}
	sort.SliceStable(out, func(i, j int) bool {
		if c := vuln.CompareVersions(out[i], out[j]); c != 0 {
			return c < 0
		}
		return out[i] < out[j]
	})
	return out
}

func dedupRanges(in []Range) []Range {
	if len(in) == 0 {
		return nil
	}
	seen := map[Range]bool{}
	out := make([]Range, 0, len(in))
	for _, r := range in {
		if seen[r] || r == (Range{}) {
			continue
		}
		seen[r] = true
		out = append(out, r)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		for _, pair := range [][2]string{{a.Prefix, b.Prefix}, {a.StartIncl, b.StartIncl}, {a.StartExcl, b.StartExcl}, {a.EndIncl, b.EndIncl}, {a.EndExcl, b.EndExcl}} {
			if pair[0] != pair[1] {
				return pair[0] < pair[1]
			}
		}
		return false
	})
	return out
}

func dedupSorted(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	m := map[string]bool{}
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" {
			m[s] = true
		}
	}
	return sortedKeys(m)
}

func sortedKeys(m map[string]bool) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// untrusted bounds and sanitizes vendor prose: CRLF → LF, control characters
// (other than LF/TAB) and invalid UTF-8 removed, whitespace trimmed, cut on a
// rune boundary at max bytes with an ellipsis.
func untrusted(s string, max int) UntrustedText {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	var b strings.Builder
	b.Grow(min(len(s), max+4))
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		if r != '\n' && r != '\t' && (unicode.IsControl(r) || r == ' ' || r == ' ') {
			continue
		}
		if b.Len()+utf8.RuneLen(r) > max {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
	}
	return UntrustedText(strings.TrimSpace(b.String()))
}

// safeURL keeps an absolute http(s) URL with a host and no userinfo, else "".
func safeURL(u string) string {
	u = strings.TrimSpace(u)
	if u == "" || len(u) > maxURLBytes {
		return ""
	}
	p, err := parseURL(u)
	if err != nil || (p.Scheme != "https" && p.Scheme != "http") || p.Host == "" || p.User != nil {
		return ""
	}
	return p.String()
}

// knownSource reports whether s is a corpus source id.
func knownSource(s string) bool {
	for _, k := range advisory.CorpusSources() {
		if s == k {
			return true
		}
	}
	return false
}
