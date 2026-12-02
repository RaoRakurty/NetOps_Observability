// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package corpus

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/ciscolisting"
	"netops/backend/internal/advisory/csaf"
	"netops/backend/internal/advisory/cverecord"
	"netops/backend/internal/advisory/kev"
	"netops/backend/internal/secfindings"
)

const fixtures = "../testdata/psirt"

func readFixture(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtures, name)) // #nosec G304 -- fixed test fixture path
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	return b
}

// csafAdvisory parses and normalizes one CSAF fixture, verifying its .sha512
// sidecar when one was captured with it.
func csafAdvisory(t testing.TB, name, source string) Advisory {
	t.Helper()
	data := readFixture(t, name)
	var sidecar []byte
	if b, err := os.ReadFile(filepath.Join(fixtures, name+".sha512")); err == nil { // #nosec G304 -- fixture
		sidecar = b
	}
	in, err := VerifySHA512(data, sidecar)
	if err != nil {
		t.Fatalf("%s: digest: %v", name, err)
	}
	doc, err := csaf.Parse(data)
	if err != nil {
		t.Fatalf("%s: parse: %v", name, err)
	}
	a, err := FromCSAF(doc, SourceMeta{Source: source, Integrity: in})
	if err != nil {
		t.Fatalf("%s: build: %v", name, err)
	}
	return a
}

func junosAdvisory(t testing.TB) Advisory {
	t.Helper()
	rec, err := cverecord.Parse(readFixture(t, "cverecord-CVE-2024-21591.json"))
	if err != nil {
		t.Fatal(err)
	}
	a, err := FromCVERecord(rec, SourceMeta{})
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func kevCatalog(t testing.TB) *kev.Catalog {
	t.Helper()
	c, err := kev.Parse(readFixture(t, "cisa-kev-trimmed.json"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func listingIndex(t testing.TB) map[string]ciscolisting.Publication {
	t.Helper()
	pubs, err := ciscolisting.Parse(readFixture(t, "cisco-publication-listing.json"))
	if err != nil {
		t.Fatal(err)
	}
	return ciscolisting.Index(pubs)
}

func platform(t *testing.T, a Advisory, cve, key string) Platform {
	t.Helper()
	for _, v := range a.Vulnerabilities {
		if v.CVE != cve {
			continue
		}
		for _, p := range v.Platforms {
			if p.Key == key {
				return p
			}
		}
	}
	t.Fatalf("%s: no platform %q under %s", a.ID, key, cve)
	return Platform{}
}

func TestFromCSAFCiscoIOSXE(t *testing.T) {
	a := csafAdvisory(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json", advisory.SourceCiscoCSAF)
	if a.ID != "cisco-sa-iosxe-tls-dos-TVgLDEZL" || a.Revision != "1.0.0" || a.Source != advisory.SourceCiscoCSAF {
		t.Fatalf("identity = %s %s %s", a.Source, a.ID, a.Revision)
	}
	if a.Integrity.DigestState != DigestVerified || a.Integrity.SignatureState != SignatureNotVerified || len(a.Integrity.SHA512) != 128 {
		t.Fatalf("integrity = %+v", a.Integrity)
	}
	if a.MaxCVSS != 7.4 || a.CVSSVersion != "3.1" || a.Severity != secfindings.SeverityHigh || a.SeverityBasis != BasisCVSS || a.Critical {
		t.Fatalf("severity = %v %s %s/%s critical=%v", a.MaxCVSS, a.CVSSVersion, a.Severity, a.SeverityBasis, a.Critical)
	}
	if !slices.Equal(a.CVEs, []string{"CVE-2026-20004"}) {
		t.Fatalf("cves = %v", a.CVEs)
	}
	p := platform(t, a, "CVE-2026-20004", "iosxe")
	if len(p.Versions) != 180 || p.Product != "Cisco IOS XE Software" || p.Vendor != "Cisco" {
		t.Fatalf("platform = %s/%s %d versions", p.Vendor, p.Product, len(p.Versions))
	}
	if len(p.Fixed) != 0 {
		t.Fatalf("Cisco states fixed releases only in prose; got structured %v", p.Fixed)
	}
	if len(a.Remediations) != 1 || a.Remediations[0].Category != "vendor_fix" || a.Remediations[0].URL != "https://software.cisco.com" {
		t.Fatalf("remediations = %+v", a.Remediations)
	}
	if !strings.HasPrefix(a.URL, "https://sec.cloudapps.cisco.com/") || !strings.Contains(string(a.Summary), "TLS library") {
		t.Fatalf("url/summary = %q / %q", a.URL, a.Summary)
	}
}

func TestFromCSAFCiscoRelationshipsAndKEV(t *testing.T) {
	a := csafAdvisory(t, "cisco-csaf-asaftd-tunnel-dos-trimmed.json", advisory.SourceCiscoCSAF)
	asa := platform(t, a, "CVE-2026-76418", "asa")
	ftd := platform(t, a, "CVE-2026-76418", "ftd")
	if !slices.Contains(asa.Versions, "9.16.1.28") || !slices.Contains(ftd.Versions, "7.0.6.1") {
		t.Fatalf("asa=%v ftd=%v", asa.Versions, ftd.Versions)
	}
	if !slices.Contains(asa.Hardware, "Cisco Firepower 2100 Series") {
		t.Fatalf("installed_on hardware not resolved: %v", asa.Hardware)
	}
	if a.KEV || a.Critical {
		t.Fatal("KEV before the join")
	}
	ApplyKEV(&a, kevCatalog(t))
	if !a.KEV || !a.Critical || !slices.Contains(a.CriticalReasons, ReasonKEV) || a.KEVCatalog != "2026.11.30" {
		t.Fatalf("after KEV join: kev=%v critical=%v reasons=%v catalog=%q", a.KEV, a.Critical, a.CriticalReasons, a.KEVCatalog)
	}
	if a.Vulnerabilities[0].KEVDateAdded == "" {
		t.Fatal("KEV dateAdded not recorded")
	}
	// The vendor bucket is unchanged by KEV (CVSS 8.6 → high); criticality is
	// a separate flag.
	if a.Severity != secfindings.SeverityHigh {
		t.Fatalf("severity = %s", a.Severity)
	}
	ApplyKEV(&a, nil) // no catalog: no-op, flags kept
	if !a.KEV {
		t.Fatal("nil catalog cleared the KEV flag")
	}
}

func TestFromCSAFCiscoPerCVEPlatforms(t *testing.T) {
	a := csafAdvisory(t, "cisco-csaf-iosxr-privesc-trimmed.json", advisory.SourceCiscoCSAF)
	p40 := platform(t, a, "CVE-2026-20040", "iosxr")
	p46 := platform(t, a, "CVE-2026-20046", "iosxr")
	if !slices.Contains(p40.Versions, "6.5.25") || slices.Contains(p46.Versions, "6.5.25") {
		t.Fatalf("6.5.25 is CVE-2026-20040 only: %v / %v", p40.Versions, p46.Versions)
	}
	if !slices.Contains(p46.Versions, "6.5.1") || slices.Contains(p40.Versions, "6.5.1") {
		t.Fatalf("6.5.1 is CVE-2026-20046 only: %v / %v", p40.Versions, p46.Versions)
	}
	// Cisco repeats one workaround text per CVE: merged into one remediation.
	var wa []Remediation
	for _, r := range a.Remediations {
		if r.Category == "workaround" {
			wa = append(wa, r)
		}
	}
	if len(wa) != 1 || !slices.Equal(wa[0].CVEs, []string{"CVE-2026-20040", "CVE-2026-20046"}) {
		t.Fatalf("workarounds = %+v", wa)
	}
}

func TestFromCSAFPaloAlto(t *testing.T) {
	a := csafAdvisory(t, "paloalto-csaf-cve-2024-3400.json", advisory.SourcePaloAltoCSAF)
	if a.MaxCVSS != 10 || a.CVSSVersion != "4.0" || !a.Critical || !slices.Contains(a.CriticalReasons, ReasonCVSS9) {
		t.Fatalf("cvss = %v %s critical=%v", a.MaxCVSS, a.CVSSVersion, a.Critical)
	}
	p := platform(t, a, "CVE-2024-3400", "panos")
	if !slices.Contains(p.Fixed, "10.2.9-h1") || !slices.Contains(p.Fixed, "11.1.2-h3") || len(p.Fixed) != 18 {
		t.Fatalf("fixed = %v", p.Fixed)
	}
	if !slices.Contains(p.Ranges, Range{StartIncl: "10.2.1", EndExcl: "10.2.1-h2"}) {
		t.Fatalf("hotfix ladder not expanded: %+v", p.Ranges)
	}
	if !slices.Contains(p.NotAffected, Range{Prefix: "10.1"}) {
		t.Fatalf("not affected = %+v", p.NotAffected)
	}
	ApplyKEV(&a, kevCatalog(t))
	if !a.KEV {
		t.Fatal("CVE-2024-3400 is KEV-listed")
	}
}

func TestExpandHotfixLadderNonASCII(t *testing.T) {
	// U+023A grows when lower-cased; the offset must come from the original.
	p := &Platform{Fixed: []string{"\u023a\u023a10.2.1-H2", "10.2.9-h1", "11.0"}}
	expandHotfixLadder(p)
	if !slices.Equal(p.Ranges, []Range{{StartIncl: "\u023a\u023a10.2.1", EndExcl: "\u023a\u023a10.2.1-H2"}, {StartIncl: "10.2.9", EndExcl: "10.2.9-h1"}}) {
		t.Fatalf("ranges = %+v", p.Ranges)
	}
}

func TestFromCSAFFortinet(t *testing.T) {
	a := csafAdvisory(t, "fortinet-csaf-fg-ir-26-273.json", advisory.SourceFortinetCSAF)
	p := platform(t, a, "CVE-2026-126259", "fortios")
	if !slices.Contains(p.Versions, "8.0.0") || !slices.Contains(p.Ranges, Range{StartIncl: "7.6.0", EndIncl: "7.6.7"}) ||
		!slices.Contains(p.Ranges, Range{Prefix: "7.0"}) {
		t.Fatalf("platform = %+v", p)
	}
	if !slices.Equal(p.Fixed, []string{"7.2.14", "7.4.13", "7.6.8", "8.0.1"}) {
		t.Fatalf("fixed from vendor_fix text = %v", p.Fixed)
	}
	if a.MaxCVSS != 9.0 || !a.Critical {
		t.Fatalf("cvss 9.0 must be critical: %v %v", a.MaxCVSS, a.Critical)
	}
	b := csafAdvisory(t, "fortinet-csaf-fg-ir-26-193.json", advisory.SourceFortinetCSAF)
	// "FortiOS/ 8.0 all versions" is listed known_not_affected here: a train
	// carved out, not an affected range.
	pb := platform(t, b, b.Vulnerabilities[0].CVE, "fortios")
	if !slices.Contains(pb.NotAffected, Range{Prefix: "8.0"}) || slices.Contains(pb.Ranges, Range{Prefix: "8.0"}) {
		t.Fatalf("FortiOS/ 8.0 all versions: ranges=%+v not_affected=%+v", pb.Ranges, pb.NotAffected)
	}
}

func TestFromCSAFAristaFirstAffected(t *testing.T) {
	a := csafAdvisory(t, "arista-csaf-advisory-223.json", advisory.SourceAristaCSAF)
	if a.ID != "Arista Networks Security Advisory 223" || a.URL == "" {
		t.Fatalf("identity = %q %q", a.ID, a.URL)
	}
	p := platform(t, a, "CVE-2026-121294", "eos")
	// first_affected is a lower bound up to the highest fix, never a single
	// affected release.
	if len(p.Versions) != 0 || !slices.Contains(p.Ranges, Range{StartIncl: "4.28.2", EndExcl: "4.37.0"}) {
		t.Fatalf("ranges = %+v versions = %v", p.Ranges, p.Versions)
	}
	if !slices.Contains(p.NotAffected, Range{Prefix: "4.33", StartIncl: "4.33.11"}) || !slices.Contains(p.Fixed, "4.36.3") {
		t.Fatalf("not affected = %+v fixed = %v", p.NotAffected, p.Fixed)
	}
	if name, err := FileName(a.ID); err != nil || name != "arista-networks-security-advisory-223.json" {
		t.Fatalf("FileName = %q %v", name, err)
	}
}

func TestFromCSAFHPEAruba(t *testing.T) {
	a := csafAdvisory(t, "hpe-networking-csaf-hpesbnw04888.json", advisory.SourceHPENetworkingCSAF)
	if a.AggregateSeverity != "high" || a.Severity != secfindings.SeverityHigh || a.SeverityBasis != BasisVendorAggregate {
		t.Fatalf("severity = %q %s/%s", a.AggregateSeverity, a.Severity, a.SeverityBasis)
	}
	p := platform(t, a, a.Vulnerabilities[0].CVE, "aoscx")
	if !slices.Contains(p.Ranges, Range{StartIncl: "10.16.0000", EndIncl: "10.16.1000"}) || !slices.Contains(p.Fixed, "10.16.1006") {
		t.Fatalf("aoscx = %+v", p)
	}
	if !slices.Contains(p.Hardware, "HPE Aruba Networking AOS-CX Switch Series") {
		t.Fatalf("model_numbers not carried as hardware: %v", p.Hardware)
	}
	cats := map[string]bool{}
	for _, r := range a.Remediations {
		cats[r.Category] = true
	}
	if !cats["vendor_fix"] || !cats["workaround"] {
		t.Fatalf("remediations = %+v", a.Remediations)
	}
}

func TestUnparsedVersionsAreRecorded(t *testing.T) {
	doc := `{"document":{"csaf_version":"2.0","category":"csaf_security_advisory","title":"t","tracking":{"id":"FG-IR-99-001","version":"1","current_release_date":"2026-01-01T00:00:00Z"}},
"product_tree":{"branches":[{"category":"vendor","name":"Fortinet PSIRT","branches":[{"category":"product","name":"FortiOS","branches":[
 {"category":"product_version_range","name":"FortiOS/7.2.0 through 7.2.5","product":{"product_id":"R1","name":"FortiOS"}},
 {"category":"product_version","name":"FortiOS/7.4.1","product":{"product_id":"E1","name":"FortiOS"}}]}]}]},
"vulnerabilities":[{"cve":"CVE-2099-0001","product_status":{"known_affected":["R1","E1"]},"scores":[{"products":["R1"],"cvss_v3":{"version":"3.1","baseScore":9.8}}]}]}`
	d, err := csaf.Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	a, err := FromCSAF(d, SourceMeta{Source: advisory.SourceFortinetCSAF})
	if err != nil {
		t.Fatal(err)
	}
	p := platform(t, a, "CVE-2099-0001", "fortios")
	if !slices.Equal(p.Unparsed, []string{"FortiOS/7.2.0 through 7.2.5"}) || !slices.Equal(p.Versions, []string{"7.4.1"}) {
		t.Fatalf("platform = %+v", p)
	}
}

func TestFromCVERecordJunos(t *testing.T) {
	a := junosAdvisory(t)
	if a.Source != advisory.SourceCVERecord || a.ID != "CVE-2024-21591" || a.URL != "https://supportportal.juniper.net/JSA75729" {
		t.Fatalf("identity = %s %s %s", a.Source, a.ID, a.URL)
	}
	if a.MaxCVSS != 9.8 || !a.Critical || a.Severity != secfindings.SeverityCritical {
		t.Fatalf("severity = %v %v %s", a.MaxCVSS, a.Critical, a.Severity)
	}
	p := platform(t, a, "CVE-2024-21591", "junos")
	if !slices.Contains(p.Ranges, Range{EndExcl: "20.4R3-S9"}) || !slices.Contains(p.Ranges, Range{StartIncl: "22.4", EndExcl: "22.4R2-S2"}) {
		t.Fatalf("ranges = %+v", p.Ranges)
	}
	if !slices.Contains(p.Fixed, "22.4R3") || !slices.Contains(p.Fixed, "21.4R3-S5") {
		t.Fatalf("fixed = %v", p.Fixed)
	}
	if !slices.Equal(p.Hardware, []string{"EX Series", "SRX Series"}) {
		t.Fatalf("hardware = %v", p.Hardware)
	}
	cats := map[string]bool{}
	for _, r := range a.Remediations {
		cats[r.Category] = true
	}
	if !cats["workaround"] || !cats["vendor_fix"] {
		t.Fatalf("remediations = %+v", a.Remediations)
	}
}

func TestCiscoListingEnrichment(t *testing.T) {
	idx := listingIndex(t)
	php := csafAdvisory(t, "cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json", advisory.SourceCiscoCSAF)
	if php.Integrity.DigestState != DigestVerified {
		t.Fatalf("php sidecar = %+v", php.Integrity)
	}
	// CSAF alone: no score, no rating → unknown, not critical.
	if php.Severity != SeverityUnknown || php.SeverityBasis != BasisNone || php.Critical {
		t.Fatalf("before listing: %s/%s critical=%v", php.Severity, php.SeverityBasis, php.Critical)
	}
	if !ApplyCiscoListing(&php, idx) {
		t.Fatal("listing did not join (case-insensitive identifier)")
	}
	if php.VendorRating != ciscolisting.SIRCritical || php.Severity != secfindings.SeverityCritical ||
		php.SeverityBasis != BasisVendorSIR || !php.Critical || !slices.Equal(php.CriticalReasons, []string{ReasonVendorCritical}) {
		t.Fatalf("after listing: rating=%s %s/%s critical=%v %v", php.VendorRating, php.Severity, php.SeverityBasis, php.Critical, php.CriticalReasons)
	}
	if php.Workarounds == nil || *php.Workarounds {
		t.Fatal("workarounds flag")
	}
	xe := csafAdvisory(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json", advisory.SourceCiscoCSAF)
	if !ApplyCiscoListing(&xe, idx) || xe.VendorRating != ciscolisting.SIRHigh || xe.SeverityBasis != BasisVendorSIR {
		t.Fatalf("iosxe enrichment: %s %s", xe.VendorRating, xe.SeverityBasis)
	}
	// Only Cisco advisories join; an absent row changes nothing.
	pan := csafAdvisory(t, "paloalto-csaf-cve-2024-3400.json", advisory.SourcePaloAltoCSAF)
	if ApplyCiscoListing(&pan, idx) {
		t.Fatal("listing joined a non-Cisco advisory")
	}
	nx := csafAdvisory(t, "cisco-csaf-nxos-mppe-trimmed.json", advisory.SourceCiscoCSAF)
	before := nx.Severity
	if ApplyCiscoListing(&nx, idx) || nx.Severity != before {
		t.Fatal("absent listing row changed the advisory")
	}
	if ApplyCiscoListing(&nx, nil) {
		t.Fatal("nil listing joined")
	}
}

func TestMergeNeverDowngrades(t *testing.T) {
	prev := csafAdvisory(t, "cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json", advisory.SourceCiscoCSAF)
	ApplyCiscoListing(&prev, listingIndex(t))
	asa := csafAdvisory(t, "cisco-csaf-asaftd-tunnel-dos-trimmed.json", advisory.SourceCiscoCSAF)
	ApplyKEV(&asa, kevCatalog(t))

	// Next sync: the listing and KEV fetches both failed — next carries neither.
	next := csafAdvisory(t, "cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json", advisory.SourceCiscoCSAF)
	m := Merge(prev, next)
	if m.VendorRating != ciscolisting.SIRCritical || !m.Critical || m.Workarounds == nil {
		t.Fatalf("listing enrichment dropped by a failed fetch: %+v", m)
	}
	nextASA := csafAdvisory(t, "cisco-csaf-asaftd-tunnel-dos-trimmed.json", advisory.SourceCiscoCSAF)
	ma := Merge(asa, nextASA)
	if !ma.KEV || !ma.Critical || ma.KEVCatalog == "" {
		t.Fatalf("KEV enrichment dropped by a failed fetch: kev=%v", ma.KEV)
	}
}

func TestVerifySHA512(t *testing.T) {
	doc := readFixture(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json")
	side := readFixture(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json.sha512")
	if in, err := VerifySHA512(doc, side); err != nil || in.DigestState != DigestVerified {
		t.Fatalf("real sidecar: %+v %v", in, err)
	}
	tampered := append([]byte(nil), doc...)
	tampered[100] ^= 1
	if _, err := VerifySHA512(tampered, side); !errors.Is(err, ErrDigestMismatch) {
		t.Fatalf("tampered err = %v", err)
	}
	for _, bad := range []string{"", "zz", strings.Repeat("g", 128), strings.Repeat("a", 5000)} {
		if _, err := VerifySHA512(doc, []byte(bad)); !errors.Is(err, ErrDigestMismatch) {
			t.Fatalf("sidecar %q err = %v", bad[:min(len(bad), 10)], err)
		}
	}
	if in, err := VerifySHA512(doc, nil); err != nil || in.DigestState != DigestNotPublished || in.SignatureState != SignatureNotVerified {
		t.Fatalf("no sidecar: %+v %v", in, err)
	}
}

func TestBuildersRefuseHostileInput(t *testing.T) {
	doc, err := csaf.Parse(readFixture(t, "fortinet-csaf-fg-ir-26-273.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := FromCSAF(doc, SourceMeta{Source: "evil"}); !errors.Is(err, ErrUnknownSource) {
		t.Fatalf("unknown source err = %v", err)
	}
	if _, err := FromCSAF(nil, SourceMeta{Source: advisory.SourceCiscoCSAF}); err == nil {
		t.Fatal("nil doc accepted")
	}
	doc.ID = "../../etc/passwd"
	if _, err := FromCSAF(doc, SourceMeta{Source: advisory.SourceFortinetCSAF}); !errors.Is(err, ErrInvalidID) {
		t.Fatalf("traversal id err = %v", err)
	}
	if _, err := FromCVERecord(nil, SourceMeta{}); err == nil {
		t.Fatal("nil record accepted")
	}
}

func TestUntrustedTextAndURL(t *testing.T) {
	got := untrusted("a\x00b\r\nc\x1b[31md e\tf", 100)
	if got != "ab\nc[31mde\tf" {
		t.Fatalf("sanitized = %q", got)
	}
	long := untrusted(strings.Repeat("é", 100), 11)
	if len(long) > 11+len("…") || !strings.HasSuffix(string(long), "…") {
		t.Fatalf("truncated = %q (%d bytes)", long, len(long))
	}
	for in, want := range map[string]string{
		"https://software.cisco.com": "https://software.cisco.com",
		"javascript:alert(1)":        "",
		"https://u:p@example.com/":   "",
		"/relative":                  "",
		"ftp://example.com/x":        "",
	} {
		if got := safeURL(in); got != want {
			t.Errorf("safeURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestIsCritical(t *testing.T) {
	cases := []struct {
		a    Advisory
		want []string
	}{
		{Advisory{MaxCVSS: 8.9}, nil},
		{Advisory{MaxCVSS: 9.0}, []string{ReasonCVSS9}},
		{Advisory{KEV: true, MaxCVSS: 5}, []string{ReasonKEV}},
		{Advisory{VendorRating: "critical"}, []string{ReasonVendorCritical}},
		{Advisory{AggregateSeverity: "Critical", MaxCVSS: 9.8, KEV: true}, []string{ReasonVendorCritical, ReasonCVSS9, ReasonKEV}},
		{Advisory{VendorRating: "high", MaxCVSS: 8}, nil},
	}
	for _, c := range cases {
		ok, reasons := IsCritical(&c.a)
		if ok != (len(c.want) > 0) || !slices.Equal(reasons, c.want) {
			t.Errorf("IsCritical(%+v) = %v %v, want %v", c.a, ok, reasons, c.want)
		}
	}
}
