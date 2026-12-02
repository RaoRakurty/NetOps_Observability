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
}

// Index is an immutable, in-memory match index over a set of advisories.
type Index struct {
	byKey      map[string][]entry
	advisories int
}

type entry struct {
	adv   *Advisory
	vuln  *Vulnerability
	plat  *Platform
	exact map[string]string // VersionKey → published spelling
	na    map[string]bool   // NotAffectedVersions keys
}

// BuildIndex indexes advisories by platform key. The slice is copied, so the
// caller may reuse it.
func BuildIndex(advs []Advisory) *Index {
	own := make([]Advisory, len(advs))
	copy(own, advs)
	ix := &Index{byKey: map[string][]entry{}, advisories: len(own)}
	for i := range own {
		a := &own[i]
		for j := range a.Vulnerabilities {
			v := &a.Vulnerabilities[j]
			for k := range v.Platforms {
				p := &v.Platforms[k]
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
				ix.byKey[p.Key] = append(ix.byKey[p.Key], e)
			}
		}
	}
	return ix
}

// Len is the number of advisories indexed.
func (ix *Index) Len() int { return ix.advisories }

// Covers reports whether any indexed advisory names the platform key.
func (ix *Index) Covers(key string) bool { return len(ix.byKey[key]) > 0 }

// Assess matches one device. Order of checks is the honesty order: no version
// → unassessed; no platform → unassessed; empty corpus → unassessed; platform
// the corpus never mentions → unassessed; otherwise affected / not affected.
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
	if !ix.Covers(key) {
		return Assessment{State: StateUnassessed, Reason: ReasonPlatformUnknown}
	}
	vkey := VersionKey(ver)
	seen := map[string]bool{}
	unparsed := map[string]bool{}
	var out []Match
	for _, e := range ix.byKey[key] {
		if !sameVendor(q.Vendor, e.plat.Vendor) {
			continue
		}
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
	switch {
	case len(out) > 0:
		return Assessment{State: StateAffected, Matches: out, Uninterpretable: un}
	case len(un) > 0:
		return Assessment{State: StateUnassessed, Reason: ReasonUnparsed, Uninterpretable: un}
	}
	return Assessment{State: StateNotAffected}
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
