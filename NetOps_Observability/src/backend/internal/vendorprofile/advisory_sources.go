// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// advisory_sources.go — the per-vendor catalog of PSIRT advisory SOURCES
// (where a vendor's advisories can be pulled from without credentials), as
// researched in docs/design/psirt-source-catalog.md (probed 2026-12-02).
//
// It is DATA ONLY: nothing in this build fetches from these URLs. A later
// sync reads them. The loader validates them strictly now so that the sync
// can trust their SHAPE — https only, no credentials, bounded enums, every
// link a feed may hand out pinned to fetch_prefixes — while still treating
// what it downloads as untrusted (§3).
//
// The platform-level `advisory` binding (AdvisoryBinding) stays the selector
// of the provider that ASSESSES a device; advisory_sources says where that
// provider's corpus can be filled from.

// AdvisorySource is one advisory feed for a vendor (schema §7 of the catalog).
type AdvisorySource struct {
	ID             string               `json:"id"`
	Kind           string               `json:"kind"`
	Role           string               `json:"role"`
	URL            string               `json:"url"` // https index/directory URL, or "ref:<id>" / "ref:<vendor>/<id>" / "ref:global/<id>"
	FetchPrefixes  []string             `json:"fetch_prefixes,omitempty"`
	HumanURL       string               `json:"human_url,omitempty"`
	Index          string               `json:"index,omitempty"`
	UA             string               `json:"ua,omitempty"`
	Cadence        string               `json:"cadence,omitempty"`
	Delta          []string             `json:"delta,omitempty"`
	Auth           string               `json:"auth"`
	Redistribution string               `json:"redistribution,omitempty"`
	Platforms      []string             `json:"platforms,omitempty"`
	ProductHints   map[string][]string  `json:"product_hints,omitempty"`
	Match          *AdvisorySourceMatch `json:"match,omitempty"`
	Confidence     string               `json:"confidence,omitempty"`
	VerifiedAt     string               `json:"verified_at,omitempty"`
	Notes          string               `json:"notes,omitempty"`
}

// AdvisorySourceMatch selects records out of a GLOBAL source (CVE 5, OSV)
// for this vendor. The vendor / product strings are the exact spellings seen
// in the CVE program data (several vendors use more than one).
type AdvisorySourceMatch struct {
	CVE5Assigners []string `json:"cve5_assigners,omitempty"`
	CVE5Vendors   []string `json:"cve5_vendors,omitempty"`
	CVE5Products  []string `json:"cve5_products,omitempty"`
	OSVEcosystem  string   `json:"osv_ecosystem,omitempty"`
	OSVPackage    string   `json:"osv_package,omitempty"`
}

// Ref reports whether the source is a reference to an entry defined
// elsewhere (a global source or another vendor's entry) and returns its
// target.
func (s AdvisorySource) Ref() (string, bool) {
	return strings.CutPrefix(s.URL, "ref:")
}

func (s AdvisorySource) clone() AdvisorySource {
	out := s
	out.FetchPrefixes = cp(s.FetchPrefixes)
	out.Delta = cp(s.Delta)
	out.Platforms = cp(s.Platforms)
	if s.ProductHints != nil {
		out.ProductHints = make(map[string][]string, len(s.ProductHints))
		for k, v := range s.ProductHints {
			out.ProductHints[k] = cp(v)
		}
	}
	if s.Match != nil {
		m := *s.Match
		m.CVE5Assigners, m.CVE5Vendors, m.CVE5Products = cp(s.Match.CVE5Assigners), cp(s.Match.CVE5Vendors), cp(s.Match.CVE5Products)
		out.Match = &m
	}
	return out
}

func cloneAdvisorySources(in []AdvisorySource) []AdvisorySource {
	if in == nil {
		return nil
	}
	out := make([]AdvisorySource, len(in))
	for i, s := range in {
		out[i] = s.clone()
	}
	return out
}

// GlobalAdvisorySources are the cross-vendor sources a vendor entry may
// reference as "ref:<id>" or "ref:global/<id>" (catalog §4/§8 "global").
// They are defined by the sync, not by a vendor document.
var globalAdvisorySources = map[string]bool{"cve5": true, "kev": true, "osv-linux": true, "osv-debian": true}

// GlobalAdvisorySourceIDs returns the referenceable global source ids, sorted.
func GlobalAdvisorySourceIDs() []string {
	out := make([]string, 0, len(globalAdvisorySources))
	for k := range globalAdvisorySources {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

var (
	advisorySourceIDRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,63}$`)
	verifiedAtRe       = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)
	advisoryEnums      = map[string]map[string]bool{
		"kind":           set("csaf", "cisco_listing", "rss_csaf", "rss", "ghsa", "cve5", "osv", "kev", "manual"),
		"role":           set("primary", "enrich", "trigger", "backstop", "manual"),
		"index":          set("", "changes_csv", "index_txt", "rss", "github_contents", "delta_json", "none"),
		"ua":             set("", "product", "go_default"),
		"delta":          set("etag", "last_modified", "changes_csv_ts", "rss_guid", "tracking_version", "content_hash", "delta_json"),
		"redistribution": set("", "tlp_white", "tlp_clear", "vendor_terms", "public", "unknown"),
		"confidence":     set("", "verified_live", "doc_claimed"),
	}
)

const maxAdvisorySources = 32

func set(vals ...string) map[string]bool {
	m := make(map[string]bool, len(vals))
	for _, v := range vals {
		m[v] = true
	}
	return m
}

// validateAdvisorySources checks one document's advisory_sources in isolation.
// platforms is the set of platform tokens the document's profiles declare.
func validateAdvisorySources(name string, srcs []AdvisorySource, platforms map[string]bool) error {
	if len(srcs) > maxAdvisorySources {
		return fmt.Errorf("vendorprofile: %s: %d advisory_sources > %d", name, len(srcs), maxAdvisorySources)
	}
	seen := map[string]bool{}
	for i, s := range srcs {
		where := fmt.Sprintf("%s: advisory_sources[%d] %q", name, i, s.ID)
		if !advisorySourceIDRe.MatchString(s.ID) {
			return fmt.Errorf("vendorprofile: %s: id must match %s", where, advisorySourceIDRe)
		}
		if seen[s.ID] {
			return fmt.Errorf("vendorprofile: %s: duplicate id", where)
		}
		seen[s.ID] = true
		for field, v := range map[string]string{"kind": s.Kind, "role": s.Role, "index": s.Index, "ua": s.UA,
			"redistribution": s.Redistribution, "confidence": s.Confidence} {
			if !advisoryEnums[field][v] {
				return fmt.Errorf("vendorprofile: %s: %s %q is not one of the allowed values", where, field, v)
			}
		}
		for _, d := range s.Delta {
			if !advisoryEnums["delta"][d] {
				return fmt.Errorf("vendorprofile: %s: delta %q is not one of the allowed values", where, d)
			}
		}
		// No source may need credentials: the owner decision is public feeds
		// only, and a profile file is no place for a secret anyway.
		if s.Auth != "none" {
			return fmt.Errorf("vendorprofile: %s: auth must be \"none\" (credentialed sources are not supported)", where)
		}
		if target, isRef := s.Ref(); isRef {
			if target == "" {
				return fmt.Errorf("vendorprofile: %s: empty ref", where)
			}
		} else if err := httpsURL(s.URL); err != nil {
			return fmt.Errorf("vendorprofile: %s: url: %w", where, err)
		}
		for _, p := range s.FetchPrefixes {
			if err := httpsURL(p); err != nil {
				return fmt.Errorf("vendorprofile: %s: fetch_prefixes %q: %w", where, p, err)
			}
		}
		if (s.Kind == "rss_csaf" || s.Kind == "csaf") && !isRefURL(s.URL) && len(s.FetchPrefixes) == 0 {
			return fmt.Errorf("vendorprofile: %s: a %s source must pin the documents it fetches with fetch_prefixes", where, s.Kind)
		}
		if s.HumanURL != "" {
			if err := httpsURL(s.HumanURL); err != nil {
				return fmt.Errorf("vendorprofile: %s: human_url: %w", where, err)
			}
		}
		if s.Cadence != "" {
			d, err := time.ParseDuration(s.Cadence)
			if err != nil || d < time.Hour || d > 31*24*time.Hour {
				return fmt.Errorf("vendorprofile: %s: cadence %q must be a duration between 1h and 744h", where, s.Cadence)
			}
		}
		if s.VerifiedAt != "" && !verifiedAtRe.MatchString(s.VerifiedAt) {
			return fmt.Errorf("vendorprofile: %s: verified_at %q must be YYYY-MM-DD", where, s.VerifiedAt)
		}
		for _, p := range s.Platforms {
			if !platforms[p] {
				return fmt.Errorf("vendorprofile: %s: platform %q is not a profile of this vendor", where, p)
			}
		}
		for k, v := range s.ProductHints {
			if !strings.HasPrefix(k, "_") && !platforms[k] {
				return fmt.Errorf("vendorprofile: %s: product_hints key %q is neither a platform of this vendor nor an _-prefixed product family", where, k)
			}
			if len(v) == 0 {
				return fmt.Errorf("vendorprofile: %s: product_hints[%q] is empty", where, k)
			}
		}
	}
	return nil
}

func isRefURL(u string) bool { return strings.HasPrefix(u, "ref:") }

// httpsURL accepts an absolute https URL with a host and no userinfo.
func httpsURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if u.Scheme != "https" || u.Host == "" || u.User != nil {
		return fmt.Errorf("%q must be an https URL with a host and no credentials", raw)
	}
	return nil
}

// validateAdvisorySourceRefs checks the cross-document rules once every
// document is decoded: a defining (non-ref) id is unique across all vendors,
// and every reference resolves to a global source or to an entry of the named
// vendor ("ref:<vendor>/<id>"; that entry may itself be a reference — the
// chain ends at a global or defining entry because every link is checked).
func validateAdvisorySourceRefs(docs []vendorDoc) error {
	defined := map[string]string{} // defining id → vendor
	urls := map[string]string{}    // "<vendor>/<id>" → url
	for _, d := range docs {
		for _, s := range d.AdvisorySources {
			urls[d.Vendor+"/"+s.ID] = s.URL
			if isRefURL(s.URL) {
				continue
			}
			if globalAdvisorySources[s.ID] {
				return fmt.Errorf("vendorprofile: %s: advisory source %q redefines a global source", d.Vendor, s.ID)
			}
			if prev, ok := defined[s.ID]; ok {
				return fmt.Errorf("vendorprofile: advisory source %q is defined by both %s and %s", s.ID, prev, d.Vendor)
			}
			defined[s.ID] = d.Vendor
		}
	}
	for _, d := range docs {
		for _, s := range d.AdvisorySources {
			if err := resolveAdvisoryRef(urls, d.Vendor+"/"+s.ID); err != nil {
				return fmt.Errorf("vendorprofile: %s: advisory source %q: %w", d.Vendor, s.ID, err)
			}
		}
	}
	return nil
}

// resolveAdvisoryRef follows a reference chain from start until it reaches a
// global source or a defining (non-ref) entry. A dangling link or a cycle is
// an error.
func resolveAdvisoryRef(urls map[string]string, start string) error {
	seen := map[string]bool{}
	cur := start
	for {
		if seen[cur] {
			return fmt.Errorf("reference cycle through %q", cur)
		}
		seen[cur] = true
		u, ok := urls[cur]
		if !ok {
			return fmt.Errorf("references %q, which no document defines", cur)
		}
		target, isRef := strings.CutPrefix(u, "ref:")
		if !isRef {
			return nil
		}
		if g, ok := strings.CutPrefix(target, "global/"); ok {
			target = g
		}
		if globalAdvisorySources[target] {
			return nil
		}
		if !strings.Contains(target, "/") {
			return fmt.Errorf("reference %q is neither a global source nor <vendor>/<id>", u)
		}
		cur = target
	}
}

// AdvisorySources returns the vendor's advisory source catalog (a copy).
func (r *Registry) AdvisorySources(vendor string) []AdvisorySource {
	v, ok := r.vendors[vendor]
	if !ok {
		return nil
	}
	return cloneAdvisorySources(v.AdvisorySources)
}
