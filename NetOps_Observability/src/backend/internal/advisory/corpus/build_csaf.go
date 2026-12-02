// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/csaf"
	"netops/backend/internal/asciifold"
	"netops/backend/internal/vuln"
)

// ErrUnknownSource — a builder or the store was handed a source id that is not
// one of advisory.CorpusSources().
var ErrUnknownSource = errors.New("corpus: unknown source")

// SourceMeta is what a builder needs to know about where a document came from.
type SourceMeta struct {
	Source    string    // an advisory.Source* corpus id
	Integrity Integrity // from VerifySHA512 (zero = not published / not checked)
}

// leaf is one resolved product: a software product (+ version spec) and, when
// it came through an installed_on relationship, the hardware it runs on.
type leaf struct {
	vendor   string
	product  string
	key      string
	spec     spec
	hardware string
	models   []string // product_identification_helper.model_numbers
}

type statusKind int

const (
	statusAffected statusKind = iota
	statusNotAffected
	statusFixed
	statusAny
)

// FromCSAF normalizes one parsed CSAF document. Vendor quirks seen in the real
// feeds are handled per source:
//
//   - Cisco: affected ids are installed_on relationships (software × hardware);
//     the software side is an exact service_pack release. No structured fixed
//     release (Cisco states it in prose / the Software Checker), so Fixed stays
//     empty rather than guessed.
//   - Palo Alto: one product id names both the affected range and its fixed
//     counterpart; fixed points are a per-maintenance-release hotfix ladder
//     (">=10.2.1-h2" fixes the 10.2.1 line), which is expanded into ranges.
//   - Fortinet: non-standard "product" branch category, product-prefixed
//     names ("FortiOS/>=7.6.0|<=7.6.7"), "7.0 all versions" trains, and fixed
//     releases only in the vendor_fix text ("Upgrade to 7.6.8 or above").
func FromCSAF(doc *csaf.Document, meta SourceMeta) (Advisory, error) {
	if doc == nil {
		return Advisory{}, fmt.Errorf("corpus: nil CSAF document")
	}
	if !knownSource(meta.Source) {
		return Advisory{}, fmt.Errorf("%w: %q", ErrUnknownSource, meta.Source)
	}
	if err := validateID(doc.ID); err != nil {
		return Advisory{}, err
	}
	a := Advisory{
		Source:            meta.Source,
		ID:                doc.ID,
		Revision:          doc.Version,
		Updated:           doc.CurrentReleaseDate,
		Published:         doc.InitialReleaseDate,
		Title:             untrusted(doc.Title, maxTitleBytes),
		Summary:           untrusted(firstNonEmpty(csaf.NoteByCategory(doc.Notes, "summary"), csaf.NoteByCategory(doc.Notes, "description")), maxSummaryBytes),
		URL:               safeURL(doc.SelfURL()),
		Publisher:         doc.Publisher.Name,
		AggregateSeverity: strings.ToLower(strings.TrimSpace(doc.AggregateSeverity)),
		Integrity:         meta.Integrity,
	}
	r := resolver{doc: doc}
	remIndex := map[string]int{}
	for i := range doc.Vulnerabilities {
		v := &doc.Vulnerabilities[i]
		id := strings.TrimSpace(v.CVE)
		if id == "" {
			id = doc.ID // a CVE-less advisory is identified by the advisory itself
		}
		cv := Vulnerability{CVE: id, Title: untrusted(v.Title, maxTitleBytes)}
		for _, s := range v.Scores {
			for _, c := range []*csaf.CVSS{s.CVSSv3, s.CVSSv4} {
				if c != nil && c.BaseScore > cv.CVSS {
					cv.CVSS, cv.CVSSVersion = c.BaseScore, c.Version
				}
			}
		}
		plats := map[string]*Platform{}
		ps := v.ProductStatus
		for _, ids := range [][]string{ps.KnownAffected, ps.LastAffected} {
			for _, pid := range ids {
				for _, l := range r.resolve(pid, statusAffected) {
					addAffected(plats, l)
				}
			}
		}
		// first_affected is a LOWER BOUND, not one affected release (Arista:
		// "first affected 4.29.2", fixed per train). It is turned into ranges
		// once the fixed releases are known (applyFirstAffected).
		firsts := map[string][]string{}
		for _, pid := range ps.FirstAffected {
			for _, l := range r.resolve(pid, statusAffected) {
				if len(l.spec.exact) == 0 {
					addAffected(plats, l) // a range / train / unparsed first_affected stays as stated
					continue
				}
				addAffected(plats, leaf{vendor: l.vendor, product: l.product, key: l.key, hardware: l.hardware})
				firsts[l.key] = append(firsts[l.key], l.spec.exact...)
			}
		}
		for _, pid := range ps.KnownNotAffected {
			for _, l := range r.resolve(pid, statusNotAffected) {
				if p := plats[l.key]; p != nil {
					p.NotAffectedVersions = append(p.NotAffectedVersions, l.spec.exact...)
					p.NotAffected = append(p.NotAffected, l.spec.ranges...)
				}
			}
		}
		for _, ids := range [][]string{ps.Fixed, ps.FirstFixed} {
			for _, pid := range ids {
				for _, l := range r.resolve(pid, statusFixed) {
					if p := plats[l.key]; p != nil {
						p.Fixed = append(p.Fixed, fixedVersions(l.spec)...)
					}
				}
			}
		}
		for key, fa := range firsts {
			applyFirstAffected(plats[key], fa)
		}
		switch meta.Source {
		case advisory.SourcePaloAltoCSAF:
			for _, p := range plats {
				expandHotfixLadder(p)
			}
		case advisory.SourceFortinetCSAF:
			fortinetFixed(plats, v.Remediations)
		}
		for _, key := range sortedPlatformKeys(plats) {
			p := plats[key]
			boundPlatform(p)
			cv.Platforms = append(cv.Platforms, *p)
		}
		for _, rem := range v.Remediations {
			addRemediation(&a, remIndex, rem, id, r)
		}
		a.Vulnerabilities = append(a.Vulnerabilities, cv)
	}
	finalize(&a)
	return a, nil
}

// resolver turns product ids into leaves.
type resolver struct{ doc *csaf.Document }

func (r resolver) resolve(pid string, status statusKind) []leaf {
	defs := disambiguate(r.doc.Products[pid], status)
	var out []leaf
	for _, d := range defs {
		if d.Relationship != nil {
			base := firstPlain(r.doc.Products[d.Relationship.ProductReference])
			if base == nil {
				continue
			}
			l, ok := leafOf(*base)
			if !ok {
				continue
			}
			if hw := firstPlain(r.doc.Products[d.Relationship.RelatesToProductReference]); hw != nil {
				l.hardware = firstNonEmpty(hw.ProductName, hw.Family, hw.FullName)
			}
			out = append(out, l)
			continue
		}
		if l, ok := leafOf(d); ok {
			out = append(out, l)
		}
	}
	return out
}

// firstPlain returns the first definition that is not itself a relationship
// (relationships are resolved one level only — a chain is not followed).
func firstPlain(defs []csaf.Product) *csaf.Product {
	for i := range defs {
		if defs[i].Relationship == nil {
			return &defs[i]
		}
	}
	return nil
}

// disambiguate picks, from several definitions sharing one product id, the
// ones that fit the status they are listed under: an affected status never
// takes a lower-bound-only range (that is the fixed side), a fixed status
// prefers exactly those. A single definition is always used as is.
func disambiguate(defs []csaf.Product, status statusKind) []csaf.Product {
	if len(defs) <= 1 || status == statusAny {
		return defs
	}
	var keep []csaf.Product
	for _, d := range defs {
		lower := d.VersionRange != "" && allLowerOnly(parseSpec(d.VersionRange, productName(d)))
		switch {
		case status == statusFixed && lower:
			keep = append(keep, d)
		case status != statusFixed && !lower:
			keep = append(keep, d)
		}
	}
	if len(keep) == 0 {
		return defs
	}
	return keep
}

func allLowerOnly(s spec) bool {
	if len(s.ranges) == 0 || len(s.exact) > 0 {
		return false
	}
	for _, r := range s.ranges {
		if !r.lowerOnly() {
			return false
		}
	}
	return true
}

func productName(p csaf.Product) string {
	return firstNonEmpty(p.ProductName, p.Family)
}

// leafOf turns a plain product definition into a leaf. The version is the
// most specific level present: service_pack, then product_version, then
// product_version_range; none means the product as a whole.
func leafOf(p csaf.Product) (leaf, bool) {
	product := firstNonEmpty(p.ProductName, p.Family, p.FullName)
	key := ProductKey(product)
	if key == "" {
		return leaf{}, false
	}
	l := leaf{vendor: p.Vendor, product: product, key: key, models: p.ModelNumbers}
	switch {
	case p.ServicePack != "":
		l.spec = parseSpec(p.ServicePack, product)
	case p.Version != "":
		l.spec = parseSpec(p.Version, product)
	case p.VersionRange != "":
		l.spec = parseSpec(p.VersionRange, product)
	default:
		l.spec = spec{all: true}
	}
	return l, true
}

func addAffected(plats map[string]*Platform, l leaf) {
	p := plats[l.key]
	if p == nil {
		p = &Platform{Key: l.key, Vendor: l.vendor, Product: l.product}
		plats[l.key] = p
	}
	p.Versions = append(p.Versions, l.spec.exact...)
	p.Ranges = append(p.Ranges, l.spec.ranges...)
	if l.spec.all {
		p.AllVersions = true
	}
	if l.spec.unparsed != "" && len(p.Unparsed) < maxRangesPerPlat {
		p.Unparsed = append(p.Unparsed, l.spec.unparsed)
	}
	for _, h := range append([]string{l.hardware}, l.models...) {
		if h != "" && len(p.Hardware) < maxHardware*4 {
			p.Hardware = append(p.Hardware, h)
		}
	}
}

// applyFirstAffected expands first_affected lower bounds against the fixed
// releases: every version from the first affected one up to the highest fixed
// release is affected, except, within each fixed release's own train, the fix
// and everything after it. With no fixed release the range is open-ended (the
// vendor says "not fixed").
//
//	first_affected 4.29.2, fixed {4.33.9, 4.34.2}
//	→ affected [4.29.2, 4.34.2), not affected 4.33.x ≥ 4.33.9 and 4.34.x ≥ 4.34.2
func applyFirstAffected(p *Platform, firsts []string) {
	if p == nil {
		return
	}
	top := ""
	for _, f := range p.Fixed {
		if top == "" || vuln.CompareVersions(f, top) > 0 {
			top = f
		}
	}
	for _, fa := range firsts {
		r := Range{StartIncl: fa}
		if top != "" && vuln.CompareVersions(top, fa) > 0 {
			r.EndExcl = top
		}
		p.Ranges = append(p.Ranges, r)
	}
	for _, f := range p.Fixed {
		if t := train(f); t != "" {
			p.NotAffected = append(p.NotAffected, Range{Prefix: t, StartIncl: f})
		}
	}
}

// fixedVersions extracts first-fixed releases from a fixed-status spec: exact
// versions, and the lower bound of a ">=X" range.
func fixedVersions(s spec) []string {
	out := append([]string(nil), s.exact...)
	for _, r := range s.ranges {
		if r.lowerOnly() && r.StartIncl != "" {
			out = append(out, r.StartIncl)
		}
	}
	return out
}

// expandHotfixLadder turns Palo Alto's per-maintenance-release fixed points
// into affected ranges: a fixed "10.2.1-h2" means [10.2.1, 10.2.1-h2) is
// affected. An upper-only affected range ("<10.2.0-h3") is bounded to its own
// release train (10.2) so it cannot claim older, unrelated trains — those are
// stated separately (and usually as known_not_affected).
func expandHotfixLadder(p *Platform) {
	for i, r := range p.Ranges {
		if !r.upperOnly() {
			continue
		}
		if t := train(firstNonEmpty(r.EndExcl, r.EndIncl)); t != "" {
			p.Ranges[i].Prefix = t
		}
	}
	for _, f := range p.Fixed {
		// Offset measured on f itself (asciifold), never on a folded copy:
		// strings.ToLower is not length-preserving for non-ASCII input.
		idx := asciifold.LastIndex(f, "-h")
		if idx <= 0 {
			continue
		}
		p.Ranges = append(p.Ranges, Range{StartIncl: f[:idx], EndExcl: f})
	}
}

// train returns the first two dot fields of a version ("10.2.0-h3" → "10.2").
func train(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return ""
	}
	minor := parts[1]
	for i, r := range minor {
		if r < '0' || r > '9' {
			minor = minor[:i]
			break
		}
	}
	if parts[0] == "" || minor == "" {
		return ""
	}
	return parts[0] + "." + minor
}

// fortinetUpgrade matches one vendor_fix line: "FortiOS 7.6: Upgrade to 7.6.8 or above".
var fortinetUpgrade = regexp.MustCompile(`(?i)^\s*(.{1,64}?)\s+[0-9][0-9.]{0,15}\s*:\s*upgrade to\s+([0-9][0-9A-Za-z.\-]{0,31})\s+or above`)

func fortinetFixed(plats map[string]*Platform, rems []csaf.Remediation) {
	for _, rem := range rems {
		if rem.Category != "vendor_fix" {
			continue
		}
		lines := strings.Split(rem.Details, "\n")
		if len(lines) > 256 {
			lines = lines[:256]
		}
		for _, line := range lines {
			m := fortinetUpgrade.FindStringSubmatch(line)
			if m == nil {
				continue
			}
			if p := plats[ProductKey(m[1])]; p != nil {
				p.Fixed = append(p.Fixed, m[2])
			}
		}
	}
}

// boundPlatform applies the per-platform bounds (a hostile document cannot
// grow one record without limit).
func boundPlatform(p *Platform) {
	if len(p.Versions) > maxVersionsPerPlat {
		p.Versions = p.Versions[:maxVersionsPerPlat]
	}
	if len(p.Ranges) > maxRangesPerPlat {
		p.Ranges = p.Ranges[:maxRangesPerPlat]
	}
	if len(p.NotAffected) > maxRangesPerPlat {
		p.NotAffected = p.NotAffected[:maxRangesPerPlat]
	}
	if len(p.NotAffectedVersions) > maxVersionsPerPlat {
		p.NotAffectedVersions = p.NotAffectedVersions[:maxVersionsPerPlat]
	}
	if len(p.Fixed) > maxRangesPerPlat {
		p.Fixed = p.Fixed[:maxRangesPerPlat]
	}
	p.Hardware = dedupSorted(p.Hardware)
	if len(p.Hardware) > maxHardware {
		p.Hardware = p.Hardware[:maxHardware]
	}
}

// addRemediation merges one CSAF remediation into the advisory, de-duplicated
// by (category, text, url) — Cisco repeats one workaround text per CVE.
func addRemediation(a *Advisory, idx map[string]int, rem csaf.Remediation, cve string, r resolver) {
	text := untrusted(rem.Details, maxRemediationBytes)
	u := safeURL(rem.URL)
	if text == "" && u == "" {
		return
	}
	k := rem.Category + "\x00" + string(text) + "\x00" + u
	i, ok := idx[k]
	if !ok {
		if len(a.Remediations) >= maxRemediations {
			return
		}
		a.Remediations = append(a.Remediations, Remediation{Category: rem.Category, Text: text, URL: u})
		i = len(a.Remediations) - 1
		idx[k] = i
	}
	a.Remediations[i].CVEs = append(a.Remediations[i].CVEs, cve)
	seen := map[string]bool{}
	for _, l := range a.Remediations[i].Platforms {
		seen[l] = true
	}
	for _, pid := range rem.ProductIDs {
		for _, l := range r.resolve(pid, statusAny) {
			if !seen[l.key] && len(seen) < maxHardware {
				seen[l.key] = true
				a.Remediations[i].Platforms = append(a.Remediations[i].Platforms, l.key)
			}
		}
	}
}

func sortedPlatformKeys(m map[string]*Platform) []string {
	keys := map[string]bool{}
	for k := range m {
		keys[k] = true
	}
	return sortedKeys(keys)
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s = strings.TrimSpace(s); s != "" {
			return s
		}
	}
	return ""
}
