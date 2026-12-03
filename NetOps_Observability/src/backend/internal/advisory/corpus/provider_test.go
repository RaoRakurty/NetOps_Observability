// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/csaf"
	"netops/backend/internal/secfindings"
)

var _ advisory.VendorAdvisoryProvider = (*LocalProvider)(nil)

// fullIndex indexes every fixture, enriched exactly as the sync will.
func fullIndex(t *testing.T) *Index {
	t.Helper()
	cat := kevCatalog(t)
	lst := listingIndex(t)
	var all []Advisory
	for f, src := range map[string]string{
		"cisco-sa-iosxe-tls-dos-tvgldezl.json":          advisory.SourceCiscoCSAF,
		"cisco-csaf-asaftd-tunnel-dos-trimmed.json":     advisory.SourceCiscoCSAF,
		"cisco-csaf-nxos-mppe-trimmed.json":             advisory.SourceCiscoCSAF,
		"cisco-csaf-iosxr-privesc-trimmed.json":         advisory.SourceCiscoCSAF,
		"cisco-csaf-sdwan-webauth-trimmed.json":         advisory.SourceCiscoCSAF,
		"cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json": advisory.SourceCiscoCSAF,
		"paloalto-csaf-cve-2024-3400.json":              advisory.SourcePaloAltoCSAF,
		"fortinet-csaf-fg-ir-26-273.json":               advisory.SourceFortinetCSAF,
		"arista-csaf-advisory-223.json":                 advisory.SourceAristaCSAF,
		"arista-csaf-advisory-225.json":                 advisory.SourceAristaCSAF,
		"hpe-networking-csaf-hpesbnw04888.json":         advisory.SourceHPENetworkingCSAF,
	} {
		a := csafAdvisory(t, f, src)
		ApplyKEV(&a, cat)
		ApplyCiscoListing(&a, lst)
		all = append(all, a)
	}
	j := junosAdvisory(t)
	ApplyKEV(&j, cat)
	all = append(all, j)
	return BuildIndex(all, testVendors{})
}

func TestAssessVersionMatching(t *testing.T) {
	ix := fullIndex(t)
	cases := []struct {
		vendor, platform, version string
		state                     string
		want                      []string // matched CVEs
	}{
		// Cisco IOS-XE exact-set membership after normalization.
		{"cisco", "IOS-XE", "17.3.2a", StateAffected, []string{"CVE-2026-20004"}},
		{"cisco", "IOS-XE", "17.03.02a", StateAffected, []string{"CVE-2026-20004"}},
		{"cisco", "ios_xe", "16.09.01", StateAffected, []string{"CVE-2026-20004"}},
		{"cisco", "IOS-XE", "17.3.4d", StateNotAffected, nil}, // letter significant: a/b/c listed, d not
		{"cisco", "IOS-XE", "16.9.1c", StateNotAffected, nil},
		{"cisco", "IOS-XE", "17.18.1", StateNotAffected, nil},
		// NX-OS spellings
		{"cisco", "NX-OS", "9.3(8)", StateAffected, []string{"CVE-2026-20032"}},
		{"cisco", "nx-os", "9.3.8", StateAffected, []string{"CVE-2026-20032"}},
		{"cisco", "NX-OS", "9.3(7a)", StateAffected, []string{"CVE-2026-20032"}},
		{"cisco", "NX-OS", "9.3(7b)", StateNotAffected, nil},
		// ASA / FTD interim releases are their own versions
		{"cisco", "asa", "9.16.1.28", StateAffected, []string{"CVE-2026-76418"}},
		{"cisco", "asa", "9.16.1.29", StateNotAffected, nil},
		{"cisco", "Cisco Secure Firewall Threat Defense (FTD) Software", "7.0.6.1", StateAffected, []string{"CVE-2026-76418"}},
		// IOS-XR: one advisory, CVE-specific affected sets
		{"cisco", "IOS-XR", "6.5.25", StateAffected, []string{"CVE-2026-20040"}},
		{"cisco", "ios_xr", "6.5.1", StateAffected, []string{"CVE-2026-20046"}},
		{"cisco", "IOS-XR", "7.1.1", StateAffected, []string{"CVE-2026-20040", "CVE-2026-20046"}},
		// Viptela / SD-WAN Manager
		{"cisco", "vManage", "20.6.1", StateAffected, []string{"CVE-2026-76504"}},
		{"cisco", "Cisco Catalyst SD-WAN Manager", "20.6.5.1.10", StateAffected, []string{"CVE-2026-76504"}},
		{"cisco", "vManage", "20.9.1", StateNotAffected, nil},
		// Product named affected without versions → reported (all-versions)
		{"cisco", "Cisco TelePresence Video Communication Server (VCS) Expressway", "X15.0.1", StateAffected, []string{"CVE-2026-126714"}},
		// PAN-OS hotfix ladder + not-affected trains
		{"Palo Alto Networks", "PAN-OS", "10.2.9", StateAffected, []string{"CVE-2024-3400"}},
		{"paloalto", "pan-os", "10.2.9-h1", StateNotAffected, nil},
		{"paloalto", "PAN-OS", "10.2.5-h5", StateAffected, []string{"CVE-2024-3400"}},
		{"paloalto", "PAN-OS", "10.2.5-h6", StateNotAffected, nil},
		{"paloalto", "PAN-OS", "10.2.0", StateAffected, []string{"CVE-2024-3400"}},
		{"paloalto", "PAN-OS", "11.1.2-h2", StateAffected, []string{"CVE-2024-3400"}},
		{"paloalto", "PAN-OS", "11.1.3", StateNotAffected, nil},
		{"paloalto", "PAN-OS", "10.1.6", StateNotAffected, nil},
		{"paloalto", "PAN-OS", "9.1.17", StateNotAffected, nil},
		// FortiOS ranges, trains, exact and sysDescr spelling
		{"fortinet", "FortiOS", "7.4.12", StateAffected, []string{"CVE-2026-126259"}},
		{"fortinet", "FortiOS", "7.4.13", StateNotAffected, nil},
		{"fortinet", "FortiOS", "7.0.15", StateAffected, []string{"CVE-2026-126259"}},
		{"fortinet", "FortiOS", "8.0.0", StateAffected, []string{"CVE-2026-126259"}},
		{"fortinet", "FortiOS", "8.0.1", StateNotAffected, nil},
		{"fortinet", "FortiOS", "v7.6.3,build3510", StateAffected, []string{"CVE-2026-126259"}},
		// Junos ranges from the CVE record
		{"juniper", "junos", "21.4R3-S4", StateAffected, []string{"CVE-2024-21591"}},
		{"Juniper Networks", "JUNOS", "21.4R3-S4.9", StateAffected, []string{"CVE-2024-21591"}},
		{"juniper", "junos", "21.4R3-S5", StateNotAffected, nil},
		{"juniper", "junos", "22.4R2-S1", StateAffected, []string{"CVE-2024-21591"}},
		{"juniper", "junos", "22.4R2-S2", StateNotAffected, nil},
		{"juniper", "junos", "22.4R3", StateNotAffected, nil},
		{"juniper", "junos", "20.4R3-S8", StateAffected, []string{"CVE-2024-21591"}},
		{"juniper", "junos", "23.2R1", StateNotAffected, nil},
		// Arista EOS: first_affected lower bound + per-train fixes, two advisories
		{"arista", "EOS", "4.28.2", StateAffected, []string{"CVE-2026-121294"}},
		{"Arista Networks", "eos", "4.30.1F", StateAffected, []string{"CVE-2026-121294", "CVE-2026-121295"}},
		{"arista", "EOS", "4.34.7", StateAffected, []string{"CVE-2026-121294", "CVE-2026-121295", "CVE-2026-121369"}},
		{"arista", "EOS", "4.34.7.1", StateAffected, []string{"CVE-2026-121294", "CVE-2026-121295"}},
		{"arista", "EOS", "4.34.9", StateNotAffected, nil},
		{"arista", "EOS", "4.36.2", StateAffected, []string{"CVE-2026-121294", "CVE-2026-121295"}},
		{"arista", "EOS", "4.36.3", StateNotAffected, nil},
		{"arista", "EOS", "4.37.1", StateNotAffected, nil},
		{"arista", "EOS", "4.27.5", StateNotAffected, nil},
		// Wrong vendor for the platform key: the platform is not covered FOR
		// THIS VENDOR — unassessed, never "not affected" on Cisco's data.
		{"juniper", "IOS-XE", "17.3.2a", StateUnassessed, nil},
	}
	for _, c := range cases {
		got := ix.Assess(advisory.Query{Vendor: c.vendor, Platform: c.platform, Version: c.version})
		var cves []string
		for _, m := range got.Matches {
			cves = append(cves, m.CVE)
		}
		if got.State != c.state || !slices.Equal(cves, c.want) {
			t.Errorf("%s %s %s: state=%s (%s) cves=%v, want %s %v", c.vendor, c.platform, c.version, got.State, got.Reason, cves, c.state, c.want)
		}
	}
}

func TestAssessHPEAruba(t *testing.T) {
	ix := fullIndex(t)
	for v, affected := range map[string]bool{
		"FL.10.16.1000": true, "10.16.0000": true, "10.16.1006": false, "GL.10.13.1090": true,
		"10.13.1101": false, "10.12.1000": false, "10.10.1160": true,
	} {
		got := ix.Assess(advisory.Query{Vendor: "aruba", Platform: "AOS-CX", Version: v})
		if affected && (got.State != StateAffected || len(got.Matches) != 13) {
			t.Errorf("AOS-CX %s: %s with %d matches, want affected by all 13 CVEs", v, got.State, len(got.Matches))
		}
		if !affected && got.State != StateNotAffected {
			t.Errorf("AOS-CX %s: %s, want not affected", v, got.State)
		}
	}
}

func TestAssessUnparsedIsUnassessed(t *testing.T) {
	doc := `{"document":{"csaf_version":"2.0","tracking":{"id":"FG-IR-99-001","version":"1"}},
"product_tree":{"branches":[{"category":"vendor","name":"Fortinet PSIRT","branches":[{"category":"product","name":"FortiOS","branches":[
 {"category":"product_version_range","name":"FortiOS/7.2.0 through 7.2.5","product":{"product_id":"R1","name":"FortiOS"}}]}]}]},
"vulnerabilities":[{"cve":"CVE-2099-0001","product_status":{"known_affected":["R1"]}}]}`
	d, err := csaf.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	odd, err := FromCSAF(d, SourceMeta{Source: advisory.SourceFortinetCSAF})
	if err != nil {
		t.Fatal(err)
	}
	ha := csafAdvisory(t, "fortinet-csaf-fg-ir-26-273.json", advisory.SourceFortinetCSAF)
	ix := BuildIndex([]Advisory{odd, ha}, testVendors{})
	// Matches nothing interpretable → unassessed, naming the advisory.
	got := ix.Assess(advisory.Query{Vendor: "fortinet", Platform: "FortiOS", Version: "7.2.14"})
	if got.State != StateUnassessed || got.Reason != ReasonUnparsed || !slices.Equal(got.Uninterpretable, []string{"fortinet-csaf/FG-IR-99-001"}) {
		t.Fatalf("7.2.14 = %+v", got)
	}
	// Affected by another advisory → affected, the uninterpretable one still listed.
	got = ix.Assess(advisory.Query{Vendor: "fortinet", Platform: "FortiOS", Version: "7.2.3"})
	if got.State != StateAffected || len(got.Uninterpretable) != 1 {
		t.Fatalf("7.2.3 = %+v", got)
	}
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	if err := s.Put(ctx, odd); err != nil {
		t.Fatal(err)
	}
	p, err := NewLocalProvider(advisory.SourceFortinetCSAF, s, testVendors{}, advisory.SourceFortinetCSAF)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := p.AdvisoriesFor(ctx, advisory.Query{Vendor: "fortinet", Platform: "FortiOS", Version: "7.2.14"}); !errors.Is(err, advisory.ErrNotCovered) {
		t.Fatalf("provider err = %v", err)
	}
}

func TestAssessUnassessedIsNeverNotAffected(t *testing.T) {
	ix := fullIndex(t)
	cases := []struct {
		q      advisory.Query
		reason string
	}{
		{advisory.Query{Vendor: "cisco", Platform: "IOS-XE", Version: ""}, ReasonNoVersion},
		{advisory.Query{Vendor: "cisco", Platform: "IOS-XE", Version: "   "}, ReasonNoVersion},
		{advisory.Query{Vendor: "cisco", Platform: "", Version: "17.3.2a"}, ReasonNoPlatform},
		{advisory.Query{Vendor: "huawei", Platform: "VRP", Version: "V800R021"}, ReasonPlatformUnknown},
		{advisory.Query{Vendor: "juniper", Platform: "Junos OS Evolved", Version: "22.4R3-EVO"}, ReasonPlatformUnknown},
	}
	for _, c := range cases {
		got := ix.Assess(c.q)
		if got.State != StateUnassessed || got.Reason != c.reason {
			t.Errorf("%+v: %s (%s), want unassessed (%s)", c.q, got.State, got.Reason, c.reason)
		}
	}
	if got := BuildIndex(nil, testVendors{}).Assess(advisory.Query{Platform: "IOS-XE", Version: "17.3.2a"}); got.State != StateUnassessed || got.Reason != ReasonEmptyCorpus {
		t.Fatalf("empty corpus = %+v", got)
	}
}

func TestLocalProviderStates(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	p, err := NewCiscoCSAFProvider(s, testVendors{})
	if err != nil {
		t.Fatal(err)
	}
	if p.Name() != advisory.SourceCiscoCSAF {
		t.Fatalf("name = %q", p.Name())
	}
	q := advisory.Query{Vendor: "cisco", Platform: "IOS-XE", Version: "17.3.2a"}

	// Empty corpus → not provisioned (unassessed).
	if _, err := p.AdvisoriesFor(ctx, q); !errors.Is(err, advisory.ErrNotProvisioned) {
		t.Fatalf("empty store err = %v", err)
	}
	// No version → unassessed even before the store is consulted.
	if _, err := p.AdvisoriesFor(ctx, advisory.Query{Vendor: "cisco", Platform: "IOS-XE"}); !errors.Is(err, advisory.ErrNoVersion) {
		t.Fatalf("no version err = %v", err)
	}

	xe := csafAdvisory(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json", advisory.SourceCiscoCSAF)
	ApplyCiscoListing(&xe, listingIndex(t))
	if err := Upsert(ctx, s, xe); err != nil {
		t.Fatal(err)
	}
	// The cached index must notice the write.
	advs, err := p.AdvisoriesFor(ctx, q)
	if err != nil || len(advs) != 1 {
		t.Fatalf("affected = %v %v", advs, err)
	}
	got := advs[0]
	if got.CVE != "CVE-2026-20004" || got.AdvisoryID != "cisco-sa-iosxe-tls-dos-TVgLDEZL" || got.Source != advisory.SourceCiscoCSAF ||
		got.Severity != secfindings.SeverityHigh || got.CVSS != 7.4 || got.AffectedVersion.Exact != "17.3.2a" ||
		got.URL != "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-iosxe-tls-dos-TVgLDEZL" {
		t.Fatalf("seam advisory = %+v", got)
	}
	// Assessed, none apply.
	advs, err = p.AdvisoriesFor(ctx, advisory.Query{Vendor: "cisco", Platform: "IOS-XE", Version: "17.18.1"})
	if err != nil || advs != nil {
		t.Fatalf("not affected = %v %v", advs, err)
	}
	// A platform this source never mentions → not covered (unassessed).
	if _, err := p.AdvisoriesFor(ctx, advisory.Query{Vendor: "cisco", Platform: "NX-OS", Version: "9.3(8)"}); !errors.Is(err, advisory.ErrNotCovered) {
		t.Fatalf("uncovered err = %v", err)
	}
	// Only its own sources: a Juniper record in the store is not Cisco's.
	if err := s.Put(ctx, junosAdvisory(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := p.AdvisoriesFor(ctx, advisory.Query{Vendor: "juniper", Platform: "junos", Version: "21.4R3-S4"}); !errors.Is(err, advisory.ErrNotCovered) {
		t.Fatalf("cross-source err = %v", err)
	}
	ctxC, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := p.AdvisoriesFor(ctxC, q); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled err = %v", err)
	}
}

func TestLocalProviderSeverityMapping(t *testing.T) {
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	p, err := NewLocalProvider("psirt", s, testVendors{}, advisory.CorpusSources()...)
	if err != nil {
		t.Fatal(err)
	}
	cat := kevCatalog(t)
	asa := csafAdvisory(t, "cisco-csaf-asaftd-tunnel-dos-trimmed.json", advisory.SourceCiscoCSAF)
	ApplyKEV(&asa, cat)
	php := csafAdvisory(t, "cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json", advisory.SourceCiscoCSAF)
	for _, a := range []Advisory{asa, php} {
		if err := s.Put(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	// KEV makes an 8.6 critical (owner classification).
	advs, err := p.AdvisoriesFor(ctx, advisory.Query{Vendor: "cisco", Platform: "asa", Version: "9.16.2"})
	if err != nil || len(advs) != 1 || advs[0].Severity != secfindings.SeverityCritical || !advs[0].KEV {
		t.Fatalf("KEV advisory = %+v %v", advs, err)
	}
	// No rating, no score, no listing: still reported (info), never dropped.
	advs, err = p.AdvisoriesFor(ctx, advisory.Query{Vendor: "cisco", Platform: "Cisco Ultra-Reliable Wireless Backhaul", Version: "17.1"})
	if err != nil || len(advs) != 1 || advs[0].Severity != secfindings.SeverityInfo || advs[0].AffectedVersion != (advisory.VersionConstraint{}) {
		t.Fatalf("unrated advisory = %+v %v", advs, err)
	}
	// FindingsFor (the seam the security lane calls) emits exposure findings.
	fs, err := advisory.FindingsFor(ctx, p, advisory.Device{Vendor: "cisco", Product: "asa", Version: "9.16.2"},
		advisory.EmitOptions{TenantID: "t1", ScanID: "s1", Now: time.Unix(0, 0).UTC()})
	if err != nil || len(fs) != 1 || fs[0].EvidenceClass != secfindings.EvidenceExposure || fs[0].ControlID != "CVE-2026-76418" ||
		fs[0].Source != secfindings.SourceVendorAPI || fs[0].TenantID != "t1" {
		t.Fatalf("findings = %+v %v", fs, err)
	}
}

func TestNewLocalProviderValidation(t *testing.T) {
	s, _ := newStore(t, FileStoreOptions{})
	if _, err := NewLocalProvider("", s, testVendors{}, advisory.SourceCiscoCSAF); err == nil {
		t.Error("empty name accepted")
	}
	if _, err := NewLocalProvider("x", nil, testVendors{}, advisory.SourceCiscoCSAF); err == nil {
		t.Error("nil store accepted")
	}
	if _, err := NewLocalProvider("x", s, testVendors{}); err == nil {
		t.Error("no sources accepted")
	}
	if _, err := NewLocalProvider("x", s, testVendors{}, advisory.SourceOfflineFeed); !errors.Is(err, ErrUnknownSource) {
		t.Errorf("offline-feed is not a corpus source: %v", err)
	}
}
