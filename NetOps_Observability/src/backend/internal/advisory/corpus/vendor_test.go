// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"netops/backend/internal/advisory"
)

// testVendors is the TEST VendorIdentity. Production resolves families from
// the vendor profiles and the sync's source bindings
// (advsync.VendorIdentity, tested there against the real registry); these
// tests pin how the matcher USES the seam, so a small fixed table is enough.
type testVendors struct{}

var testSourceFamily = map[string]string{
	advisory.SourceCiscoCSAF:         "cisco",
	advisory.SourcePaloAltoCSAF:      "paloalto",
	advisory.SourceFortinetCSAF:      "fortinet",
	advisory.SourceAristaCSAF:        "arista",
	advisory.SourceHPENetworkingCSAF: "aruba",
}

func testFamily(v string) (string, bool) {
	var b strings.Builder
	for _, r := range strings.ToLower(v) {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	n := b.String()
	for _, fam := range [][2]string{{"cisco", "cisco"}, {"paloalto", "paloalto"}, {"fortinet", "fortinet"},
		{"juniper", "juniper"}, {"arista", "arista"}, {"hewlettpackard", "aruba"}, {"hpe", "aruba"},
		{"aruba", "aruba"}, {"hp", "aruba"}, {"huawei", "huawei"}, {"nokia", "nokia"}} {
		if strings.HasPrefix(n, fam[0]) {
			return fam[1], true
		}
	}
	return "", false
}

func (testVendors) DeviceVendorFamily(v string) (string, bool) { return testFamily(v) }

func (testVendors) AdvisoryVendorFamily(source, platformVendor, publisher string) (string, bool) {
	if f, ok := testSourceFamily[source]; ok {
		return f, true
	}
	if f, ok := testFamily(platformVendor); ok {
		return f, true
	}
	return testFamily(publisher)
}

// collidingCorpus is three advisories from three vendors whose products all
// key to the generic "sdwan" platform — the 2026-12-03 lab shape: Arista's
// VeloCloud "SD-WAN" (no vendor string on the product, as Arista's CSAF
// publishes it), HPE's EdgeConnect SD-WAN, and Cisco's vEdge.
func collidingCorpus() []Advisory {
	return []Advisory{
		{Source: advisory.SourceAristaCSAF, ID: "Arista Networks Security Advisory 203", Publisher: "Arista PSIRT",
			Vulnerabilities: []Vulnerability{{CVE: "CVE-2026-98432", CVSS: 9.8, Platforms: []Platform{
				{Key: "sdwan", Product: "SD-WAN", AllVersions: true},
				{Key: "cloudvisionportal", Vendor: "Arista Networks, Inc.", Product: "CloudVision Portal", AllVersions: true},
			}}}},
		{Source: advisory.SourceHPENetworkingCSAF, ID: "HPESBNW00001", Publisher: "HPE PSIRT",
			Vulnerabilities: []Vulnerability{{CVE: "CVE-2026-90001", CVSS: 7.5, Platforms: []Platform{
				{Key: "sdwan", Vendor: "Hewlett Packard Enterprise", Product: "EdgeConnect SD-WAN", Versions: []string{"20.6.1"}},
			}}}},
		{Source: advisory.SourceFortinetCSAF, ID: "FG-IR-26-001", Publisher: "Fortinet PSIRT",
			Vulnerabilities: []Vulnerability{{CVE: "CVE-2026-90002", CVSS: 6.1, Platforms: []Platform{
				{Key: "sdwan", Vendor: "Fortinet", Product: "Secure SD-WAN", AllVersions: true},
			}}}},
		{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-sdwan-vedge", Publisher: "Cisco PSIRT",
			Vulnerabilities: []Vulnerability{{CVE: "CVE-2026-90003", CVSS: 5.3, Platforms: []Platform{
				{Key: "sdwan", Vendor: "Cisco", Product: "Cisco SD-WAN vEdge Router", Versions: []string{"20.6.1"}},
			}}}},
	}
}

func advIDs(ms []Match) []string {
	var out []string
	for _, m := range ms {
		out = append(out, m.Advisory.ID)
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// TestAssessNeverMatchesAcrossVendors is the 2026-12-03 lab defect: a Cisco
// vEdge (product viptela → platform key sdwan) matched Arista's VeloCloud
// advisory because the product token collided and the advisory's platform
// carried no vendor string.
func TestAssessNeverMatchesAcrossVendors(t *testing.T) {
	ix := BuildIndex(collidingCorpus(), testVendors{})
	for _, c := range []struct {
		vendor string
		want   []string
	}{
		{"cisco", []string{"cisco-sa-sdwan-vedge"}},
		{"Cisco Systems, Inc.", []string{"cisco-sa-sdwan-vedge"}},
		{"arista", []string{"Arista Networks Security Advisory 203"}},
		{"Arista Networks", []string{"Arista Networks Security Advisory 203"}},
		{"aruba", []string{"HPESBNW00001"}},
		{"hp", []string{"HPESBNW00001"}},
		{"fortinet", []string{"FG-IR-26-001"}},
	} {
		got := ix.Assess(advisory.Query{Vendor: c.vendor, Platform: "viptela", Version: "20.6.1"})
		if got.State != StateAffected || !slices.Equal(advIDs(got.Matches), c.want) {
			t.Errorf("vendor %q: %s %v, want affected by exactly %v", c.vendor, got.State, advIDs(got.Matches), c.want)
		}
		// Applicable is the vendor's own advisories for the platform, never another's.
		for _, r := range got.Applicable {
			if !slices.Contains(c.want, r.ID) {
				t.Errorf("vendor %q: applicable carries another vendor's advisory %+v", c.vendor, r)
			}
		}
	}
	// A vendor with no advisory for the platform: the platform is not covered
	// FOR THAT VENDOR — unassessed, never "not affected" on another's data.
	got := ix.Assess(advisory.Query{Vendor: "juniper", Platform: "sdwan", Version: "20.6.1"})
	if got.State != StateUnassessed || got.Reason != ReasonPlatformUnknown || got.Applicable == nil || len(got.Applicable) != 0 {
		t.Fatalf("juniper on sdwan = %+v", got)
	}
	// A vendor that resolves to no family is unassessed, whatever collides.
	got = ix.Assess(advisory.Query{Vendor: "acme widgets", Platform: "sdwan", Version: "20.6.1"})
	if got.State != StateUnassessed || got.Reason != ReasonNoVendor || got.Applicable != nil {
		t.Fatalf("unknown vendor = %+v", got)
	}
	got = ix.Assess(advisory.Query{Vendor: "", Platform: "sdwan", Version: "20.6.1"})
	if got.State != StateUnassessed || got.Reason != ReasonNoVendor {
		t.Fatalf("empty vendor = %+v", got)
	}
}

// TestAssessUnattributedPlatformMatchesNothing: a platform whose vendor cannot
// be established from the source, its own vendor string or the publisher is
// not indexed — it can match no device of any vendor.
func TestAssessUnattributedPlatformMatchesNothing(t *testing.T) {
	orphan := Advisory{Source: advisory.SourceCVERecord, ID: "CVE-2026-99999", Publisher: "some-cna",
		Vulnerabilities: []Vulnerability{{CVE: "CVE-2026-99999", Platforms: []Platform{
			{Key: "sdwan", Vendor: "n/a", Product: "SD-WAN", AllVersions: true},
		}}}}
	ix := BuildIndex([]Advisory{orphan}, testVendors{})
	if ix.Unattributed() != 1 {
		t.Fatalf("unattributed = %d", ix.Unattributed())
	}
	for _, v := range []string{"cisco", "arista", "fortinet"} {
		if got := ix.Assess(advisory.Query{Vendor: v, Platform: "sdwan", Version: "1.0"}); got.State != StateUnassessed || got.Reason != ReasonPlatformUnknown {
			t.Errorf("%s matched an unattributed platform: %+v", v, got)
		}
	}
	// A CVE record attributes by its affected vendor, then its assigner.
	rec := orphan
	rec.Vulnerabilities = []Vulnerability{{CVE: "CVE-2026-99999", Platforms: []Platform{{Key: "junos", Vendor: "n/a", Product: "Junos OS", AllVersions: true}}}}
	rec.Publisher = "juniper"
	ix = BuildIndex([]Advisory{rec}, testVendors{})
	if got := ix.Assess(advisory.Query{Vendor: "juniper", Platform: "junos", Version: "21.4R3"}); got.State != StateAffected {
		t.Fatalf("assigner-attributed record = %+v", got)
	}
	if got := ix.Assess(advisory.Query{Vendor: "cisco", Platform: "junos", Version: "21.4R3"}); got.State != StateUnassessed {
		t.Fatalf("cisco matched a juniper record: %+v", got)
	}
}

// TestNilVendorIdentityFailsClosed: without an identity nothing is indexed
// and no device is assessed — never a match on the platform key alone.
func TestNilVendorIdentityFailsClosed(t *testing.T) {
	ix := BuildIndex(collidingCorpus(), nil)
	if got := ix.Assess(advisory.Query{Vendor: "cisco", Platform: "sdwan", Version: "20.6.1"}); got.State != StateUnassessed {
		t.Fatalf("nil identity assessed: %+v", got)
	}
	s, _ := newStore(t, FileStoreOptions{})
	if _, err := NewLocalProvider("x", s, nil, advisory.SourceCiscoCSAF); err == nil {
		t.Fatal("a provider without a vendor identity was accepted")
	}
}

// TestApplicableListsEveryAdvisoryForThePlatform: matched or not, every
// advisory of the device's family for its platform is applicable — the set
// the register reconciles stored rows against.
func TestApplicableListsEveryAdvisoryForThePlatform(t *testing.T) {
	ix := BuildIndex(collidingCorpus(), testVendors{})
	got := ix.Assess(advisory.Query{Vendor: "cisco", Platform: "sdwan", Version: "20.9.1"})
	if got.State != StateNotAffected || len(got.Applicable) != 1 || got.Applicable[0] != (AdvisoryRef{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-sdwan-vedge"}) {
		t.Fatalf("not affected = %+v", got)
	}
	if got := ix.Assess(advisory.Query{Vendor: "cisco", Platform: "sdwan", Version: ""}); got.Applicable != nil {
		t.Fatalf("no version must say nothing about applicability: %+v", got)
	}
	ctx := context.Background()
	s, _ := newStore(t, FileStoreOptions{})
	p, err := NewLocalProvider("psirt", s, testVendors{}, advisory.CorpusSources()...)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range collidingCorpus() {
		if err := s.Put(ctx, a); err != nil {
			t.Fatal(err)
		}
	}
	advs, err := p.AdvisoriesFor(ctx, advisory.Query{Vendor: "cisco", Platform: "viptela", Version: "20.6.1"})
	if err != nil || len(advs) != 1 || advs[0].AdvisoryID != "cisco-sa-sdwan-vedge" {
		t.Fatalf("provider = %+v %v", advs, err)
	}
	if _, err := p.AdvisoriesFor(ctx, advisory.Query{Vendor: "acme", Platform: "viptela", Version: "20.6.1"}); !errors.Is(err, advisory.ErrNotCovered) {
		t.Fatalf("unknown vendor err = %v", err)
	}
}
