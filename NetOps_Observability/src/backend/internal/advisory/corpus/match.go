// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"sort"

	"netops/backend/internal/advisory"
)

// Assessment states. UNASSESSED is never collapsed into NOT_AFFECTED.
const (
	StateAffected    = "affected"
	StateNotAffected = "not_affected"
	StateUnassessed  = "unassessed"
)

// Unassessed reasons.
const (
	ReasonNoVersion       = "device software version unknown"
	ReasonNoPlatform      = "device platform unknown"
	ReasonEmptyCorpus     = "advisory corpus holds no advisories for this source"
	ReasonPlatformUnknown = "advisory corpus does not cover this platform"
	ReasonUnparsed        = "an advisory for this platform states affected versions the corpus cannot interpret"
)

// Match is one (advisory, vulnerability) that applies to the queried device.
type Match struct {
	Advisory *Advisory // read-only view into the index
	CVE      string
	CVSS     float64
	KEV      bool
	Platform string // platform key
	// By is how the version matched: "exact", "range" or "all-versions" (the
	// advisory names the product as affected without listing versions).
	By         string
	Constraint advisory.VersionConstraint
	Fixed      []string
}

// Assessment is the answer for one device.
type Assessment struct {
	State   string
	Reason  string // set when State is unassessed
	Matches []Match
	// Uninterpretable lists the advisories (source/id) whose affected versions
	// for this platform could not be interpreted and that matched nothing.
	// Non-empty without matches → State is unassessed (ReasonUnparsed).
	Uninterpretable []string
	// Applicable is, once the device's vendor family and platform key are
	// resolved, EVERY advisory that names that (family, platform) — matched or
	// not, possibly none. A stored verdict for an advisory outside it does not
	// apply to the device at all (its product was re-identified, or an earlier
	// looser match wrote it). nil means the device could not be resolved that
	// far (no version, no platform, no vendor, empty corpus): nothing can be
	// said about what does not apply.
	Applicable []AdvisoryRef
}

// Index is an immutable, in-memory match index over a set of advisories,
// keyed by (vendor family, platform key).
type Index struct {
	byKey      map[string][]entry
	advisories int
	vid        VendorIdentity
	// unattributed counts affected platforms whose vendor family could not be
	// established: they are not indexed, so they match no device.
	unattributed int
}

type entry struct {
	adv   *Advisory
	vuln  *Vulnerability
	plat  *Platform
	exact map[string]string // VersionKey → published spelling
	na    map[string]bool   // NotAffectedVersions keys
}

// BuildIndex indexes advisories by (vendor family, platform key), the vendor
// family of each affected platform resolved through vid. A platform whose
// family cannot be resolved is not indexed — it matches no device — and a nil
// vid resolves nothing (fail closed). The slice is copied, so the caller may
// reuse it.
func BuildIndex(advs []Advisory, vid VendorIdentity) *Index {
	own := make([]Advisory, len(advs))
	copy(own, advs)
	ix := &Index{byKey: map[string][]entry{}, advisories: len(own), vid: vid}
	for i := range own {
		a := &own[i]
		for j := range a.Vulnerabilities {
			v := &a.Vulnerabilities[j]
			for _, p := range indexPlatforms(a, v) {
				fam, ok := platformFamily(vid, a, p)
				if !ok {
					ix.unattributed++
					continue
				}
				e := entry{adv: a, vuln: v, plat: p, exact: map[string]string{}, na: map[string]bool{}}
				for _, ver := range p.Versions {
					if key := VersionKey(ver); key != "" {
						e.exact[key] = ver
					}
				}
				for _, ver := range p.NotAffectedVersions {
					if key := VersionKey(ver); key != "" {
						e.na[key] = true
					}
				}
				fk := familyKey(fam, p.Key)
				ix.byKey[fk] = append(ix.byKey[fk], e)
			}
		}
	}
	return ix
}

// indexPlatforms is the platforms one vulnerability is indexed under: each
// stored platform, plus the control components its advisory names but its
// product tree omits (control_components.go). A platform stored under the
// UNMAPPED form of its product name (keyed before a ProductKey mapping for
// that product existed — "catalystsdwancontroller") is indexed under today's
// key: a record is rewritten only when the vendor changes the document, so
// without this a new mapping would never reach the stored corpus. Any other
// stored key is kept as is. The stored records are never modified: re-keyed
// platforms are copies.
func indexPlatforms(a *Advisory, v *Vulnerability) []*Platform {
	out := make([]*Platform, 0, len(v.Platforms))
	for k := range v.Platforms {
		p := &v.Platforms[k]
		if key := ProductKey(p.Product); key != "" && key != p.Key && p.Key == unmappedKey(p.Product) {
			cp := *p
			cp.Key = key
			p = &cp
		}
		out = append(out, p)
	}
	for _, p := range impliedControlComponents(a, v) {
		cp := p
		out = append(out, &cp)
	}
	return out
}

// Len is the number of advisories indexed.
func (ix *Index) Len() int { return ix.advisories }

// Unattributed is the number of affected platforms left out of the index
// because their vendor family could not be established.
func (ix *Index) Unattributed() int { return ix.unattributed }

// Covers reports whether any indexed advisory names the platform key for the
// vendor family.
func (ix *Index) Covers(family, key string) bool { return len(ix.byKey[familyKey(family, key)]) > 0 }

// Assess matches one device. Order of checks is the honesty order: no version
// → unassessed; no platform → unassessed; empty corpus → unassessed; vendor
// that resolves to no family → unassessed; a (vendor family, platform) the
// corpus never mentions → unassessed; otherwise affected / not affected. An
// advisory is considered ONLY when its vendor family equals the device's.
func (ix *Index) Assess(q advisory.Query) Assessment {
	ver := NormalizeVersion(q.Version)
	if ver == "" {
		return Assessment{State: StateUnassessed, Reason: ReasonNoVersion}
	}
	key := ProductKey(q.Platform)
	if key == "" {
		return Assessment{State: StateUnassessed, Reason: ReasonNoPlatform}
	}
	if ix == nil || ix.advisories == 0 {
		return Assessment{State: StateUnassessed, Reason: ReasonEmptyCorpus}
	}
	fam, ok := deviceFamily(ix.vid, q.Vendor)
	if !ok {
		return Assessment{State: StateUnassessed, Reason: ReasonNoVendor}
	}
	if !ix.Covers(fam, key) {
		return Assessment{State: StateUnassessed, Reason: ReasonPlatformUnknown, Applicable: []AdvisoryRef{}}
	}
	vkey := VersionKey(ver)
	seen := map[string]bool{}
	unparsed := map[string]bool{}
	applicable := map[AdvisoryRef]bool{}
	var out []Match
	for _, e := range ix.byKey[familyKey(fam, key)] {
		applicable[AdvisoryRef{Source: e.adv.Source, ID: e.adv.ID}] = true
		m, ok := matchEntry(e, ver, vkey)
		if !ok {
			if len(e.plat.Unparsed) > 0 {
				unparsed[e.adv.Source+"/"+e.adv.ID] = true
			}
			continue
		}
		id := e.adv.Source + "\x00" + e.adv.ID + "\x00" + e.vuln.CVE
		if seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, m)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.Advisory.Source != b.Advisory.Source {
			return a.Advisory.Source < b.Advisory.Source
		}
		if a.Advisory.ID != b.Advisory.ID {
			return a.Advisory.ID < b.Advisory.ID
		}
		return a.CVE < b.CVE
	})
	un := sortedKeys(unparsed)
	refs := sortedRefs(applicable)
	switch {
	case len(out) > 0:
		return Assessment{State: StateAffected, Matches: out, Uninterpretable: un, Applicable: refs}
	case len(un) > 0:
		return Assessment{State: StateUnassessed, Reason: ReasonUnparsed, Uninterpretable: un, Applicable: refs}
	}
	return Assessment{State: StateNotAffected, Applicable: refs}
}

func sortedRefs(m map[AdvisoryRef]bool) []AdvisoryRef {
	out := make([]AdvisoryRef, 0, len(m))
	for r := range m {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Source != out[j].Source {
			return out[i].Source < out[j].Source
		}
		return out[i].ID < out[j].ID
	})
	return out
}

func matchEntry(e entry, ver, vkey string) (Match, bool) {
	p := e.plat
	if e.na[vkey] {
		return Match{}, false
	}
	for _, r := range p.NotAffected {
		if r.Matches(ver) {
			return Match{}, false
		}
	}
	m := Match{Advisory: e.adv, CVE: e.vuln.CVE, CVSS: e.vuln.CVSS, KEV: e.vuln.KEV, Platform: p.Key, Fixed: p.Fixed}
	if pub, ok := e.exact[vkey]; ok {
		m.By, m.Constraint = "exact", advisory.VersionConstraint{Exact: pub}
		return m, true
	}
	for _, r := range p.Ranges {
		if r.Matches(ver) {
			m.By, m.Constraint = "range", r.Constraint()
			return m, true
		}
	}
	if p.AllVersions {
		m.By = "all-versions"
		return m, true
	}
	return Match{}, false
}
