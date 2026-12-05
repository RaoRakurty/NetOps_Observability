// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"regexp"
	"strings"
)

// control_components.go — the Catalyst SD-WAN control components an advisory
// NAMES as affected but whose product tree leaves out.
//
// Cisco's Catalyst SD-WAN control plane is three components on ONE release
// train: the Manager (vManage), the Controller (vSmart) and the Validator
// (vBond). Cisco's fixed-software table for them is keyed by "Cisco Catalyst
// SD-WAN Release", not by component, and the CSAF product tree is incomplete:
//
//   - cisco-sa-sdwan-rpa-EHchtZk (CVE-2026-20127, KEV, "Catalyst SD-WAN
//     Controller Authentication Bypass") says it affects the Controller, the
//     Manager and the Validator, and its tree lists the Manager only;
//   - cisco-sa-sdwan-rpa2-v69WY2SW (CVE-2026-20182, KEV) and
//     cisco-sa-sdwan-privesc-4uxFrdzx (CVE-2026-20245, KEV) name all three and
//     list the Manager and the Controller;
//   - no Cisco CSAF document lists "Cisco Catalyst SD-WAN Validator" at all
//     (live corpus, 2026-12-05).
//
// Matched on the tree alone, a vBond is never assessed and a vSmart misses the
// advisory named after it. So, when the advisory's lead sentence ("A
// vulnerability in … could allow") names a control component the tree omits,
// that component is added carrying the affected releases of a component the
// tree DOES list for the same vulnerability — Cisco's own release list for the
// shared train. Deliberately narrow:
//
//   - one vulnerability per advisory only: with several, the lead sentence
//     cannot say which CVE affects which component;
//   - the vendor family of the donor platform is kept, so the added platform
//     is attributed exactly as the listed one is;
//   - a component the tree lists is never touched, and nothing is added
//     unless the tree lists at least one control component;
//   - the lead sentence must sit inside one sentence (no period between
//     "vulnerability in" and "could allow"), so a title quoted from another
//     advisory is not read as this one's scope.
//
// It runs when the match index is built (BuildIndex), so it applies to the
// stored corpus as it is, without re-fetching any document.

// controlComponent is one member of the shared-train group.
type controlComponent struct {
	key     string   // platform key (ProductKey of the product)
	product string   // the vendor's current product name
	names   []string // lower-cased spellings that name it in prose
	donors  []string // keys whose releases it takes, in preference order
}

// sdwanControlComponents is the group. A function, not a package variable
// (no mutable globals): the data is fixed.
func sdwanControlComponents() []controlComponent {
	return []controlComponent{
		{key: "sdwanmanager", product: "Cisco Catalyst SD-WAN Manager",
			names: []string{"sd-wan manager", "vmanage"}, donors: []string{"sdwancontroller", "sdwanvalidator"}},
		{key: "sdwancontroller", product: "Cisco Catalyst SD-WAN Controller",
			names: []string{"sd-wan controller", "vsmart"}, donors: []string{"sdwanvalidator", "sdwanmanager"}},
		{key: "sdwanvalidator", product: "Cisco Catalyst SD-WAN Validator",
			names: []string{"sd-wan validator", "vbond"}, donors: []string{"sdwancontroller", "sdwanmanager"}},
	}
}

// leadSentence captures the scope of "A vulnerability in <scope> could allow"
// (or "Multiple vulnerabilities in …"), within one sentence. RE2: linear time
// on untrusted text, and the span is bounded.
var leadSentence = regexp.MustCompile(`(?i)\bvulnerabilit(?:y|ies)\s+in\s+([^.]{1,600}?)\s+could\s+allow\b`)

// leadScope returns the lower-cased product scope of the summary's lead
// sentence, or "".
func leadScope(summary string) string {
	m := leadSentence.FindStringSubmatch(summary)
	if len(m) < 2 {
		return ""
	}
	return strings.ToLower(m[1])
}

// impliedControlComponents returns the control-component platforms advisory a
// names for vulnerability v that v's platforms leave out (see the file
// comment for every condition). The returned platforms are fresh values; the
// advisory is not modified.
func impliedControlComponents(a *Advisory, v *Vulnerability) []Platform {
	if a == nil || v == nil || len(a.Vulnerabilities) != 1 {
		return nil
	}
	group := sdwanControlComponents()
	listed := map[string]*Platform{}
	for i := range v.Platforms {
		p := &v.Platforms[i]
		k := ProductKey(p.Product)
		if k == "" {
			k = p.Key
		}
		for _, c := range group {
			if c.key == k && listed[k] == nil {
				listed[k] = p
			}
		}
	}
	if len(listed) == 0 || len(listed) == len(group) {
		return nil
	}
	scope := leadScope(string(a.Summary))
	if scope == "" {
		return nil
	}
	var out []Platform
	for _, c := range group {
		if listed[c.key] != nil || !namesAny(scope, c.names) {
			continue
		}
		var donor *Platform
		for _, d := range c.donors {
			if listed[d] != nil {
				donor = listed[d]
				break
			}
		}
		if donor == nil {
			continue
		}
		out = append(out, Platform{
			Key:                 c.key,
			Vendor:              donor.Vendor,
			Product:             c.product,
			Versions:            append([]string(nil), donor.Versions...),
			Ranges:              append([]Range(nil), donor.Ranges...),
			AllVersions:         donor.AllVersions,
			NotAffectedVersions: append([]string(nil), donor.NotAffectedVersions...),
			NotAffected:         append([]Range(nil), donor.NotAffected...),
			Fixed:               append([]string(nil), donor.Fixed...),
			Unparsed:            append([]string(nil), donor.Unparsed...),
		})
	}
	return out
}

func namesAny(scope string, names []string) bool {
	for _, n := range names {
		if strings.Contains(scope, n) {
			return true
		}
	}
	return false
}
