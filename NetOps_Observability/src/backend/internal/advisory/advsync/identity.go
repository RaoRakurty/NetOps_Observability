// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"fmt"
	"sort"
	"strings"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/vendorprofile"
)

// identity.go — vendor identity for advisory MATCHING (corpus.VendorIdentity),
// derived from exactly the profile data the sync's source list is derived
// from, so "whose advisory is this?" and "where did the sync fetch it?" can
// never disagree.
//
//   - A vendor FAMILY is the set of vendor profiles that publish through one
//     synced advisory source (HPE Networking's CSAF is declared by aruba and
//     referenced by hp → one family). Its id is the family's smallest vendor
//     id, so it is deterministic.
//   - A single-vendor source (every CSAF feed) attributes EVERY advisory it
//     carries to its family, whatever product name or vendor string a
//     document uses: Arista's VeloCloud "SD-WAN" product carries no vendor
//     string at all and is still Arista's, and HPE's Silver Peak / EdgeConnect
//     products are HPE's.
//   - The CVE-record source is shared by every vendor, so a CVE record is
//     attributed per affected product: its own vendor string first (the cve5
//     vendor spellings the profiles declare, then the registry's inventory
//     vendor resolution), then its assigner (the cve5 assigners the profiles
//     declare). A spelling or assigner two families declare (e.g. "n/a")
//     attributes nothing; an unattributable product matches no device.
//   - A device's vendor is resolved through the registry (exact vendor id,
//     else InventoryVendorID) and folded onto its family.
//
// No vendor is named here.

// VendorIdentity implements corpus.VendorIdentity over the vendor-profile
// registry and the sync's source bindings.
type VendorIdentity struct {
	reg       *vendorprofile.Registry
	family    map[string]string // vendor id → family id
	bySource  map[string]string // corpus source → family (single-family sources)
	names     map[string]string // squashed cve5 vendor spelling → family; "" = ambiguous
	assigners map[string]string // lower-cased cve5 assigner → family; "" = ambiguous
}

var _ corpus.VendorIdentity = (*VendorIdentity)(nil)

// NewVendorIdentity derives the identity from the registry.
func NewVendorIdentity(reg *vendorprofile.Registry) (*VendorIdentity, error) {
	srcs, err := Sources(reg)
	if err != nil {
		return nil, err
	}
	parent := map[string]string{}
	for _, v := range reg.VendorIDs() {
		parent[v] = v
	}
	var find func(string) string
	find = func(v string) string {
		p, ok := parent[v]
		if !ok {
			parent[v] = v
			return v
		}
		if p == v {
			return v
		}
		r := find(p)
		parent[v] = r
		return r
	}
	union := func(a, b string) {
		ra, rb := find(a), find(b)
		if ra == rb {
			return
		}
		// The smaller id is the root, so the family id is deterministic.
		if rb < ra {
			ra, rb = rb, ra
		}
		parent[rb] = ra
	}
	single := func(s Source) bool {
		return s.Corpus != "" && s.Corpus != advisory.SourceCVERecord && len(s.Vendors) > 0
	}
	for _, s := range srcs {
		if !single(s) {
			continue
		}
		for _, v := range s.Vendors[1:] {
			union(s.Vendors[0], v)
		}
	}
	id := &VendorIdentity{reg: reg, family: map[string]string{}, bySource: map[string]string{},
		names: map[string]string{}, assigners: map[string]string{}}
	for v := range parent {
		id.family[v] = find(v)
	}
	for _, s := range srcs {
		if !single(s) {
			continue
		}
		fam := id.family[s.Vendors[0]]
		if prev, ok := id.bySource[s.Corpus]; ok && prev != fam {
			return nil, fmt.Errorf("advsync: corpus source %q is bound to two vendor families (%s, %s)", s.Corpus, prev, fam)
		}
		id.bySource[s.Corpus] = fam
	}
	claim := func(m map[string]string, key, fam string) {
		if key == "" {
			return
		}
		if prev, ok := m[key]; ok && prev != fam {
			m[key] = "" // two families declare it: it attributes nothing
			return
		}
		m[key] = fam
	}
	for _, s := range srcs {
		for _, sel := range s.CVE5 {
			fam := id.family[sel.Vendor]
			if fam == "" {
				continue
			}
			for _, n := range sel.Vendors {
				claim(id.names, squash(n), fam)
			}
			for _, a := range sel.Assigners {
				claim(id.assigners, strings.ToLower(strings.TrimSpace(a)), fam)
			}
		}
	}
	return id, nil
}

// DeviceVendorFamily implements corpus.VendorIdentity.
func (id *VendorIdentity) DeviceVendorFamily(vendor string) (string, bool) {
	if id == nil || id.reg == nil {
		return "", false
	}
	v := strings.ToLower(strings.TrimSpace(vendor))
	if v == "" {
		return "", false
	}
	if _, ok := id.reg.Vendor(v); !ok {
		var found bool
		if v, found = id.reg.InventoryVendorID(vendor); !found {
			return "", false
		}
	}
	return id.familyOf(v), true
}

// AdvisoryVendorFamily implements corpus.VendorIdentity.
func (id *VendorIdentity) AdvisoryVendorFamily(source, platformVendor, publisher string) (string, bool) {
	if id == nil || id.reg == nil {
		return "", false
	}
	if fam, ok := id.bySource[source]; ok {
		return fam, true
	}
	if source != advisory.SourceCVERecord {
		// A source no profile binds: nobody can say whose it is.
		return "", false
	}
	if pv := strings.TrimSpace(platformVendor); pv != "" {
		if fam, ok := id.names[squash(pv)]; ok {
			if fam != "" {
				return fam, true
			}
		} else if v, ok := id.reg.InventoryVendorID(pv); ok {
			return id.familyOf(v), true
		}
	}
	if fam := id.assigners[strings.ToLower(strings.TrimSpace(publisher))]; fam != "" {
		return fam, true
	}
	return "", false
}

// Families returns each family's member vendor ids (diagnostics and tests).
func (id *VendorIdentity) Families() map[string][]string {
	out := map[string][]string{}
	for v, f := range id.family {
		out[f] = append(out[f], v)
	}
	for f := range out {
		sort.Strings(out[f])
	}
	return out
}

func (id *VendorIdentity) familyOf(vendorID string) string {
	if f := id.family[vendorID]; f != "" {
		return f
	}
	return vendorID
}

// squash lower-cases s and keeps letters and digits only.
func squash(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(s)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}
