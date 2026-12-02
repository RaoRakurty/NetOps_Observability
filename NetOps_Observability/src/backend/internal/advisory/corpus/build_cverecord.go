// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"fmt"
	"strings"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/cverecord"
	"netops/backend/internal/vuln"
)

// FromCVERecord normalizes one CVE JSON 5 record (source cve-record). The CNA
// container's affected[] ranges become platform ranges; ADP containers
// contribute metrics (CVSS, CISA KEV) but never affected versions — the CNA
// is the authority on what it ships.
//
// Version semantics (CVE 5 schema): {version, lessThan} is [version,
// lessThan); lessThanOrEqual closes the end; a bare version is exact; a
// version of "0" / "*" means "from the beginning". Juniper writes two bounds
// into one lessThan ("22.4R2-S2, 22.4R3"); the lowest one is the bound of the
// line that starts at version, so the minimum is used. Every lessThan value is
// also recorded as a fixed release.
func FromCVERecord(rec *cverecord.Record, meta SourceMeta) (Advisory, error) {
	if rec == nil {
		return Advisory{}, fmt.Errorf("corpus: nil CVE record")
	}
	if meta.Source == "" {
		meta.Source = advisory.SourceCVERecord
	}
	if !knownSource(meta.Source) {
		return Advisory{}, fmt.Errorf("%w: %q", ErrUnknownSource, meta.Source)
	}
	if err := validateID(rec.ID); err != nil {
		return Advisory{}, err
	}
	cna := rec.CNA
	a := Advisory{
		Source:    meta.Source,
		ID:        rec.ID,
		Revision:  rec.DateUpdated,
		Updated:   rec.DateUpdated,
		Published: rec.DatePublished,
		Title:     untrusted(cna.Title, maxTitleBytes),
		Summary:   untrusted(cverecord.English(cna.Descriptions), maxSummaryBytes),
		URL:       recordURL(rec),
		Publisher: rec.Assigner,
		Integrity: meta.Integrity,
	}
	v := Vulnerability{CVE: rec.ID, Title: a.Title}
	for _, c := range append([]cverecord.Container{cna}, rec.ADP...) {
		for _, m := range c.Metrics {
			for _, s := range []*cverecord.CVSS{m.CVSSv40, m.CVSSv31, m.CVSSv30} {
				if s != nil && s.BaseScore > v.CVSS {
					v.CVSS, v.CVSSVersion = s.BaseScore, s.Version
				}
			}
			if m.KEVDateAdded != "" {
				v.KEV, v.KEVDateAdded = true, m.KEVDateAdded
			}
		}
	}
	plats := map[string]*Platform{}
	for _, af := range cna.Affected {
		key := ProductKey(af.Product)
		if key == "" {
			continue
		}
		p := plats[key]
		if p == nil {
			p = &Platform{Key: key, Vendor: af.Vendor, Product: strings.TrimSpace(af.Product)}
			plats[key] = p
		}
		p.Hardware = append(p.Hardware, af.Platforms...)
		affectedAny := false
		for _, ver := range af.Versions {
			r, exact, fixed := cveRange(ver)
			sp := spec{}
			if exact != "" {
				sp.exact = []string{exact}
			} else if r != (Range{}) {
				sp.ranges = []Range{r}
			}
			if !sp.valid() {
				// Prose or a placeholder where a version belongs: unparsed.
				// An affected one makes the platform unassessed for this CVE.
				if strings.EqualFold(ver.Status, "affected") && len(p.Unparsed) < maxRangesPerPlat {
					affectedAny = true
					p.Unparsed = append(p.Unparsed, strings.TrimSpace(ver.Version+" "+ver.LessThan+" "+ver.LessThanOrEqual))
				}
				continue
			}
			for _, f := range fixed {
				if validVersion(f) {
					p.Fixed = append(p.Fixed, f)
				}
			}
			switch strings.ToLower(ver.Status) {
			case "affected":
				affectedAny = true
				if exact != "" {
					p.Versions = append(p.Versions, exact)
				} else if r != (Range{}) {
					p.Ranges = append(p.Ranges, r)
				}
			case "unaffected":
				if exact != "" {
					p.NotAffectedVersions = append(p.NotAffectedVersions, exact)
				} else if r != (Range{}) {
					p.NotAffected = append(p.NotAffected, r)
				}
			}
		}
		if !affectedAny && strings.EqualFold(af.DefaultStatus, "affected") {
			p.AllVersions = true
		}
	}
	for _, key := range sortedPlatformKeys(plats) {
		p := plats[key]
		if len(p.Versions) == 0 && len(p.Ranges) == 0 && len(p.Unparsed) == 0 && !p.AllVersions {
			continue // a product the record only lists as unaffected
		}
		boundPlatform(p)
		v.Platforms = append(v.Platforms, *p)
	}
	a.Vulnerabilities = []Vulnerability{v}
	for _, w := range cna.Workarounds {
		addText(&a, "workaround", w.Value, rec.ID)
	}
	for _, s := range cna.Solutions {
		addText(&a, "vendor_fix", s.Value, rec.ID)
	}
	finalize(&a)
	return a, nil
}

// cveRange converts one versions[] entry. It returns either an exact version
// or a range, plus the fixed releases its upper bound names.
func cveRange(v cverecord.Version) (Range, string, []string) {
	start := strings.TrimSpace(v.Version)
	if start == "0" || start == "*" || strings.EqualFold(start, "all") {
		start = ""
	}
	if len(start) > 64 {
		return Range{}, "", nil
	}
	lt, lte := strings.TrimSpace(v.LessThan), strings.TrimSpace(v.LessThanOrEqual)
	switch {
	case lt == "*" || lte == "*": // "from start onwards"
		if start == "" {
			return Range{}, "", nil
		}
		return Range{StartIncl: start}, "", nil
	case lt != "":
		var fixed []string
		bound := ""
		for _, part := range strings.Split(lt, ",") {
			part = strings.TrimSpace(part)
			if part == "" || len(part) > 64 || len(fixed) >= 16 {
				continue
			}
			fixed = append(fixed, part)
			if bound == "" || vuln.CompareVersions(part, bound) < 0 {
				bound = part
			}
		}
		if bound == "" {
			return Range{}, "", nil
		}
		return Range{StartIncl: start, EndExcl: bound}, "", fixed
	case lte != "":
		if len(lte) > 64 {
			return Range{}, "", nil
		}
		return Range{StartIncl: start, EndIncl: lte}, "", nil
	case start == "":
		return Range{}, "", nil
	}
	return Range{}, start, nil
}

func addText(a *Advisory, category, text, cve string) {
	t := untrusted(text, maxRemediationBytes)
	if t == "" || len(a.Remediations) >= maxRemediations {
		return
	}
	a.Remediations = append(a.Remediations, Remediation{Category: category, Text: t, CVEs: []string{cve}})
}

// recordURL prefers the CNA's vendor-advisory reference, else the CVE page.
func recordURL(rec *cverecord.Record) string {
	for _, r := range rec.CNA.References {
		for _, t := range r.Tags {
			if t == "vendor-advisory" {
				if u := safeURL(r.URL); u != "" {
					return u
				}
			}
		}
	}
	return "https://www.cve.org/CVERecord?id=" + rec.ID
}
