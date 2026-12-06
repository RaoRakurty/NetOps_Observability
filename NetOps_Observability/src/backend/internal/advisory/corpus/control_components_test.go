// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"slices"
	"testing"

	"netops/backend/internal/advisory"
)

// The three Catalyst SD-WAN control components each key onto their own
// platform under every spelling Cisco has used for them: the current CSAF
// product families, the Viptela-era names, and the product name the
// inventory side gives a controller's own node (nms.ControllerNodeProduct).
func TestProductKeyControlComponents(t *testing.T) {
	cases := map[string]string{
		// Manager (vManage)
		"Cisco Catalyst SD-WAN Manager": "sdwanmanager", // CSAF product_family (live corpus)
		"Catalyst SD-WAN Manager":       "sdwanmanager",
		"Cisco SD-WAN vManage":          "sdwanmanager",
		"Cisco SD-WAN vManage Software": "sdwanmanager",
		"vManage":                       "sdwanmanager",
		// Controller (vSmart)
		"Cisco Catalyst SD-WAN Controller":        "sdwancontroller", // CSAF product_family (live corpus)
		"Catalyst SD-WAN Controller":              "sdwancontroller",
		"Cisco SD-WAN Controller":                 "sdwancontroller",
		"Cisco SD-WAN vSmart Controller Software": "sdwancontroller",
		"Cisco SD-WAN vSmart":                     "sdwancontroller",
		"Cisco vSmart Controller":                 "sdwancontroller",
		"vSmart":                                  "sdwancontroller",
		// Validator (vBond)
		"Cisco Catalyst SD-WAN Validator":          "sdwanvalidator",
		"Catalyst SD-WAN Validator":                "sdwanvalidator",
		"Cisco SD-WAN Validator":                   "sdwanvalidator",
		"Cisco SD-WAN vBond Orchestrator Software": "sdwanvalidator",
		"Cisco SD-WAN vBond":                       "sdwanvalidator",
		"Cisco vBond Orchestrator":                 "sdwanvalidator",
		"vBond":                                    "sdwanvalidator",
		// The edges stay where they were.
		"Cisco SD-WAN vEdge Router":    "sdwan",
		"Cisco Catalyst SD-WAN":        "sdwan",
		"Cisco IOS XE Catalyst SD-WAN": "iosxe",
	}
	for in, want := range cases {
		if got := ProductKey(in); got != want {
			t.Errorf("ProductKey(%q) = %q, want %q", in, got, want)
		}
	}
}

// controllerIndex indexes the two real CVE advisories about the controllers
// (trimmed to the 20.6 and 20.18 trains): CVE-2026-20127, whose product tree
// lists only the Manager, and CVE-2026-20182, which lists the Manager and the
// Controller. Both name all three components in their lead sentence.
func controllerIndex(t *testing.T) *Index {
	t.Helper()
	var all []Advisory
	for _, f := range []string{"cisco-csaf-sdwan-rpa-trimmed.json", "cisco-csaf-sdwan-rpa2-trimmed.json", "cisco-csaf-sdwan-webauth-trimmed.json"} {
		all = append(all, csafAdvisory(t, f, advisory.SourceCiscoCSAF))
	}
	return BuildIndex(all, testVendors{})
}

func TestControllerRolesMatchControllerAdvisories(t *testing.T) {
	ix := controllerIndex(t)
	cases := []struct {
		name, product, version string
		state                  string
		cves                   []string
		reason                 string
	}{
		// vManage 20.6.1 (the lab): both controller CVEs, plus the
		// Manager-only web-auth advisory.
		{"manager affected", "Cisco Catalyst SD-WAN Manager", "20.6.1", StateAffected,
			[]string{"CVE-2026-20127", "CVE-2026-20182", "CVE-2026-76504"}, ""},
		// vSmart 20.6.1: CVE-2026-20182 from the tree, CVE-2026-20127 from
		// the lead sentence (the tree omits the Controller), and NOT the
		// Manager-only web-auth advisory.
		{"controller affected", "Cisco Catalyst SD-WAN Controller", "20.6.1", StateAffected,
			[]string{"CVE-2026-20127", "CVE-2026-20182"}, ""},
		// vBond 20.6.1: no Cisco tree ever lists the Validator; both
		// advisories name it.
		{"validator affected", "Cisco Catalyst SD-WAN Validator", "20.6.1", StateAffected,
			[]string{"CVE-2026-20127", "CVE-2026-20182"}, ""},
		// A release none of the lists name is not affected.
		{"controller fixed", "Cisco Catalyst SD-WAN Controller", "20.18.4", StateNotAffected, nil, ""},
		{"validator fixed", "Cisco Catalyst SD-WAN Validator", "20.18.4", StateNotAffected, nil, ""},
		{"manager fixed", "Cisco Catalyst SD-WAN Manager", "20.18.4.1", StateNotAffected, nil, ""},
		// 20.18.2.1 is outside CVE-2026-20127's list but inside the
		// Controller's list for CVE-2026-20182.
		{"validator between fixes", "Cisco Catalyst SD-WAN Validator", "20.18.2.1", StateAffected,
			[]string{"CVE-2026-20182"}, ""},
		// No version → unassessed, never a pass.
		{"controller no version", "Cisco Catalyst SD-WAN Controller", "", StateUnassessed, nil, ReasonNoVersion},
		{"validator no version", "Cisco Catalyst SD-WAN Validator", "", StateUnassessed, nil, ReasonNoVersion},
	}
	for _, c := range cases {
		got := ix.Assess(advisory.Query{Vendor: "cisco", Platform: c.product, Version: c.version})
		var cves []string
		for _, m := range got.Matches {
			cves = append(cves, m.CVE)
		}
		if got.State != c.state || !slices.Equal(cves, c.cves) || got.Reason != c.reason {
			t.Errorf("%s: state=%s reason=%q cves=%v, want %s %q %v", c.name, got.State, got.Reason, cves, c.state, c.reason, c.cves)
		}
		for _, m := range got.Matches {
			if want := ProductKey(c.product); m.Platform != want {
				t.Errorf("%s: %s matched on platform %q, want %q", c.name, m.CVE, m.Platform, want)
			}
		}
	}
}

// A vEdge is not a control component: the controller advisories never reach
// the Viptela edge platform, and another vendor never matches them.
func TestControllerAdvisoriesStayOnTheControlPlane(t *testing.T) {
	ix := controllerIndex(t)
	if got := ix.Assess(advisory.Query{Vendor: "cisco", Platform: "viptela", Version: "20.6.1"}); got.State != StateUnassessed || len(got.Matches) != 0 {
		t.Fatalf("a vEdge was assessed against the controller advisories: %+v", got)
	}
	if got := ix.Assess(advisory.Query{Vendor: "juniper", Platform: "Cisco Catalyst SD-WAN Validator", Version: "20.6.1"}); got.State != StateUnassessed || len(got.Matches) != 0 {
		t.Fatalf("another vendor matched a Cisco controller advisory: %+v", got)
	}
}

// The tree-omission rule is narrow: it adds only a component the lead
// sentence names, only from a component the tree lists for that one
// vulnerability, and never for a multi-vulnerability advisory.
func TestImpliedControlComponentsIsNarrow(t *testing.T) {
	mgr := Platform{Key: "sdwanmanager", Vendor: "Cisco", Product: "Cisco Catalyst SD-WAN Manager", Versions: []string{"20.6.1"}, Fixed: []string{"20.9.1"}}
	ctl := Platform{Key: "sdwancontroller", Vendor: "Cisco", Product: "Cisco Catalyst SD-WAN Controller", Versions: []string{"20.6.2"}}
	all3 := "A vulnerability in Cisco Catalyst SD-WAN Controller, formerly SD-WAN vSmart, Cisco Catalyst SD-WAN Manager, formerly SD-WAN vManage, and Cisco Catalyst SD-WAN Validator, formerly SD-WAN vBond, could allow an attacker to do things."
	adv := func(summary string, vulns ...Vulnerability) *Advisory {
		return &Advisory{Source: advisory.SourceCiscoCSAF, ID: "x", Summary: UntrustedText(summary), Vulnerabilities: vulns}
	}
	keys := func(ps []Platform) []string {
		var out []string
		for _, p := range ps {
			out = append(out, p.Key)
		}
		return out
	}

	// Manager only in the tree, all three named: Controller and Validator
	// added with the Manager's releases.
	a := adv(all3, Vulnerability{CVE: "CVE-1", Platforms: []Platform{mgr}})
	got := impliedControlComponents(a, &a.Vulnerabilities[0])
	if !slices.Equal(keys(got), []string{"sdwancontroller", "sdwanvalidator"}) {
		t.Fatalf("implied = %v", keys(got))
	}
	for _, p := range got {
		if !slices.Equal(p.Versions, mgr.Versions) || !slices.Equal(p.Fixed, mgr.Fixed) || p.Vendor != "Cisco" {
			t.Fatalf("%s did not take the Manager's releases: %+v", p.Key, p)
		}
	}
	// The donor is never aliased: changing the copy leaves the stored record.
	got[0].Versions[0] = "mutated"
	if mgr.Versions[0] != "20.6.1" {
		t.Fatal("the implied platform aliases the stored one")
	}

	// Manager and Controller listed: the Validator takes the Controller's.
	a = adv(all3, Vulnerability{CVE: "CVE-1", Platforms: []Platform{mgr, ctl}})
	got = impliedControlComponents(a, &a.Vulnerabilities[0])
	if len(got) != 1 || got[0].Key != "sdwanvalidator" || !slices.Equal(got[0].Versions, ctl.Versions) {
		t.Fatalf("validator from controller = %+v", got)
	}

	// Refusals.
	for name, a := range map[string]*Advisory{
		"lead sentence names only the manager": adv("A vulnerability in the web UI of Cisco Catalyst SD-WAN Manager could allow XSS.",
			Vulnerability{CVE: "CVE-1", Platforms: []Platform{mgr}}),
		"two vulnerabilities":              adv(all3, Vulnerability{CVE: "CVE-1", Platforms: []Platform{mgr}}, Vulnerability{CVE: "CVE-2", Platforms: []Platform{mgr}}),
		"no control component in the tree": adv(all3, Vulnerability{CVE: "CVE-1", Platforms: []Platform{{Key: "sdwan", Vendor: "Cisco", Product: "Cisco SD-WAN vEdge Router", Versions: []string{"20.6.1"}}}}),
		"no lead sentence":                 adv("Cisco Catalyst SD-WAN Validator and Controller are mentioned here.", Vulnerability{CVE: "CVE-1", Platforms: []Platform{mgr}}),
		// A title quoted from another advisory, then a period: not this
		// advisory's scope.
		"scope crosses a sentence": adv("See the Cisco Catalyst SD-WAN Validator Bypass Vulnerability. A vulnerability in the web UI of Cisco Catalyst SD-WAN Manager could allow XSS.",
			Vulnerability{CVE: "CVE-1", Platforms: []Platform{mgr}}),
	} {
		v := &a.Vulnerabilities[0]
		if got := impliedControlComponents(a, v); len(got) != 0 {
			t.Errorf("%s: implied %v", name, keys(got))
		}
	}
	if impliedControlComponents(nil, nil) != nil {
		t.Fatal("nil advisory")
	}
}

// A record stored before a product-name mapping existed keeps its old key on
// disk; the index re-keys it from the product name, without modifying it.
func TestIndexReKeysStoredPlatforms(t *testing.T) {
	stale := Advisory{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-old", Publisher: "Cisco PSIRT",
		Vulnerabilities: []Vulnerability{{CVE: "CVE-2026-1", Platforms: []Platform{
			{Key: "catalystsdwancontroller", Vendor: "Cisco", Product: "Cisco Catalyst SD-WAN Controller", Versions: []string{"20.6.1"}},
		}}}}
	advs := []Advisory{stale}
	ix := BuildIndex(advs, testVendors{})
	got := ix.Assess(advisory.Query{Vendor: "cisco", Platform: "Cisco Catalyst SD-WAN Controller", Version: "20.6.1"})
	if got.State != StateAffected || len(got.Matches) != 1 || got.Matches[0].Platform != "sdwancontroller" {
		t.Fatalf("stale-keyed record = %+v", got)
	}
	if advs[0].Vulnerabilities[0].Platforms[0].Key != "catalystsdwancontroller" {
		t.Fatal("the index modified the stored record")
	}
}
