// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package csaf

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"netops/backend/internal/advisory/jsonguard"
)

const fixtureDir = "../testdata/psirt"

func load(t testing.TB, name string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(fixtureDir, name)) // #nosec G304 -- fixed test fixture path
	if err != nil {
		t.Fatalf("read fixture %s: %v", name, err)
	}
	return b
}

func mustParse(t *testing.T, name string) *Document {
	t.Helper()
	d, err := Parse(load(t, name))
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return d
}

func TestParseCiscoIOSXE(t *testing.T) {
	d := mustParse(t, "cisco-sa-iosxe-tls-dos-tvgldezl.json")
	if d.ID != "cisco-sa-iosxe-tls-dos-TVgLDEZL" || d.Version != "1.0.0" || d.CSAFVersion != "2.0" {
		t.Fatalf("meta = %q %q %q", d.ID, d.Version, d.CSAFVersion)
	}
	if d.CurrentReleaseDate != "2026-03-25T16:00:00+00:00" || d.Publisher.Name != "Cisco" {
		t.Fatalf("release/publisher = %q / %q", d.CurrentReleaseDate, d.Publisher.Name)
	}
	if d.AggregateSeverity != "" {
		t.Fatalf("Cisco CSAF carries no aggregate_severity, got %q", d.AggregateSeverity)
	}
	if !strings.Contains(d.SelfURL(), "cisco-sa-iosxe-tls-dos-TVgLDEZL") {
		t.Fatalf("self url = %q", d.SelfURL())
	}
	if !strings.Contains(NoteByCategory(d.Notes, "summary"), "TLS library of Cisco IOS XE") {
		t.Fatal("summary note missing")
	}
	if !strings.Contains(NotesByTitle(d.Notes, "fixed software"), "Software Checker") {
		t.Fatal("Fixed Software note missing")
	}
	ps := d.Products["CSAFPID-242308"]
	if len(ps) != 1 {
		t.Fatalf("CSAFPID-242308 defs = %d", len(ps))
	}
	p := ps[0]
	if p.Vendor != "Cisco" || p.Family != "Cisco IOS XE Software" || p.Version != "16.9" ||
		p.ServicePack != "16.9.1a" || p.LeafCategory != "service_pack" {
		t.Fatalf("flattened product = %+v", p)
	}
	if len(d.Vulnerabilities) != 1 {
		t.Fatalf("vulns = %d", len(d.Vulnerabilities))
	}
	v := d.Vulnerabilities[0]
	if v.CVE != "CVE-2026-20004" || len(v.ProductStatus.KnownAffected) != 180 {
		t.Fatalf("vuln = %s affected=%d", v.CVE, len(v.ProductStatus.KnownAffected))
	}
	if len(v.Scores) != 1 || v.Scores[0].CVSSv3 == nil || v.Scores[0].CVSSv3.BaseScore != 7.4 || v.Scores[0].CVSSv3.Version != "3.1" {
		t.Fatalf("scores = %+v", v.Scores)
	}
	if len(v.Remediations) != 1 || v.Remediations[0].Category != "vendor_fix" || v.Remediations[0].URL != "https://software.cisco.com" {
		t.Fatalf("remediations = %+v", v.Remediations)
	}
	if len(v.IDs) != 2 || v.IDs[0].SystemName != "Cisco Bug ID" {
		t.Fatalf("ids = %+v", v.IDs)
	}
	if len(d.Warnings) != 0 {
		t.Fatalf("warnings on a clean document: %v", d.Warnings)
	}
}

func TestParseCiscoRelationships(t *testing.T) {
	d := mustParse(t, "cisco-csaf-asaftd-tunnel-dos-trimmed.json")
	ka := d.Vulnerabilities[0].ProductStatus.KnownAffected
	if len(ka) == 0 {
		t.Fatal("no known_affected")
	}
	rel := d.Products[ka[0]]
	if len(rel) != 1 || rel[0].Relationship == nil || rel[0].Relationship.Category != "installed_on" {
		t.Fatalf("known_affected[0] %q is not a relationship: %+v", ka[0], rel)
	}
	base := d.Products[rel[0].Relationship.ProductReference]
	hw := d.Products[rel[0].Relationship.RelatesToProductReference]
	if len(base) != 1 || base[0].ServicePack == "" || len(hw) != 1 || hw[0].ProductName == "" {
		t.Fatalf("relationship does not resolve: base=%+v hw=%+v", base, hw)
	}
}

func TestParsePaloAltoReusedIDs(t *testing.T) {
	d := mustParse(t, "paloalto-csaf-cve-2024-3400.json")
	defs := d.Products["PANW-PAN-OS-193"]
	if len(defs) != 2 {
		t.Fatalf("PAN reuses PANW-PAN-OS-193 for two ranges; got %d defs", len(defs))
	}
	if defs[0].VersionRange != "vers:generic/PAN-OS<10.2.0-h3" || defs[1].VersionRange != "vers:generic/PAN-OS>=10.2.0-h3" {
		t.Fatalf("defs = %q / %q", defs[0].VersionRange, defs[1].VersionRange)
	}
	v := d.Vulnerabilities[0]
	if len(v.Scores) != 1 || v.Scores[0].CVSSv4 == nil || v.Scores[0].CVSSv4.BaseScore != 10 {
		t.Fatalf("cvss v4 = %+v", v.Scores)
	}
	if len(v.ProductStatus.Fixed) != 18 || len(v.ProductStatus.KnownNotAffected) != 6 {
		t.Fatalf("status = %+v", v.ProductStatus)
	}
}

func TestParseFortinet(t *testing.T) {
	d := mustParse(t, "fortinet-csaf-fg-ir-26-273.json")
	defs := d.Products["FortiOS >=7.6.0|<=7.6.7"]
	if len(defs) != 1 || defs[0].ProductName != "FortiOS" || defs[0].VersionRange != "FortiOS/>=7.6.0|<=7.6.7" {
		t.Fatalf("fortinet range product = %+v", defs)
	}
	v := d.Vulnerabilities[0]
	if v.Scores[0].CVSSv3.BaseScore != 9.0 {
		t.Fatalf("score = %v", v.Scores[0].CVSSv3.BaseScore)
	}
	// Fortinet's known_not_affected ids ("FortiOS-8.0.1") are not defined in
	// the product tree: recorded as a warning, not silently dropped.
	if len(d.Warnings) != 1 || !strings.Contains(d.Warnings[0], "name no product") {
		t.Fatalf("warnings = %v", d.Warnings)
	}
}

func TestParseHPEArubaAndArista(t *testing.T) {
	d := mustParse(t, "hpe-networking-csaf-hpesbnw04888.json")
	if d.AggregateSeverity != "High" || len(d.Vulnerabilities) != 13 {
		t.Fatalf("aggregate=%q vulns=%d", d.AggregateSeverity, len(d.Vulnerabilities))
	}
	p := d.Products["10.16.1006"]
	if len(p) != 1 || p[0].ProductName != "AOS-CX" || p[0].Version != "AOS-CX 10.16.1006" ||
		len(p[0].ModelNumbers) != 1 || p[0].ModelNumbers[0] != "HPE Aruba Networking AOS-CX Switch Series" {
		t.Fatalf("aruba product = %+v", p)
	}
	r := d.Products[">=10.16.0000|<=10.16.1000"]
	if len(r) != 1 || r[0].VersionRange != "vers:semver/>=10.16.0000|<=10.16.1000" {
		t.Fatalf("aruba range = %+v", r)
	}
	a := mustParse(t, "arista-csaf-advisory-223.json")
	if a.ID != "Arista Networks Security Advisory 223" || len(a.Vulnerabilities) != 2 {
		t.Fatalf("arista = %q %d", a.ID, len(a.Vulnerabilities))
	}
	if len(a.Vulnerabilities[0].ProductStatus.FirstAffected) != 1 || len(a.Vulnerabilities[0].ProductStatus.Fixed) != 5 {
		t.Fatalf("arista status = %+v", a.Vulnerabilities[0].ProductStatus)
	}
}

func TestParseCSAF21Metrics(t *testing.T) {
	doc := `{"document":{"csaf_version":"2.1","category":"csaf_vex","tracking":{"id":"X-21"}},
"product_tree":{"full_product_names":[{"product_id":"P1","name":"P 1.0"}]},
"vulnerabilities":[{"cve":"CVE-2026-1","product_status":{"known_affected":["P1"]},
"metrics":[{"products":["P1"],"content":{"cvss_v4":{"version":"4.0","baseScore":9.3}}},{"products":["P1"],"content":{"epss":{}}}]}]}`
	d, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if d.CSAFVersion != "2.1" || len(d.Vulnerabilities[0].Scores) != 1 || d.Vulnerabilities[0].Scores[0].CVSSv4.BaseScore != 9.3 {
		t.Fatalf("2.1 metrics = %+v", d.Vulnerabilities[0].Scores)
	}
	if _, err := Parse([]byte(strings.Replace(doc, `"2.1"`, `"2.2"`, 1))); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unknown 2.x version err = %v", err)
	}
}

func TestParseProviderMetadata(t *testing.T) {
	pm, err := ParseProviderMetadata(load(t, "cisco-provider-metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if pm.MirrorOnAggregators == nil || *pm.MirrorOnAggregators {
		t.Fatal("Cisco declares mirror_on_CSAF_aggregators=false")
	}
	if len(pm.Distributions) != 1 || pm.Distributions[0].DirectoryURL != "https://www.cisco.com/.well-known/csaf/" {
		t.Fatalf("distributions = %+v", pm.Distributions)
	}
	if len(pm.OpenPGPKeys) != 1 {
		t.Fatalf("keys = %+v", pm.OpenPGPKeys)
	}
	for _, f := range []string{"paloalto-provider-metadata.json"} {
		pm, err := ParseProviderMetadata(load(t, f))
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if len(pm.Distributions) == 0 || pm.Publisher.Name == "" {
			t.Fatalf("%s: %+v", f, pm)
		}
	}
	if _, err := ParseProviderMetadata([]byte(`{"metadata_version":"1.0"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("err = %v", err)
	}
}

const minimal = `{"document":{"csaf_version":"2.0","category":"csaf_base","title":"t","tracking":{"id":"X-1","version":"1"}},
"product_tree":{"branches":[{"category":"vendor","name":"V","branches":[{"category":"product_name","name":"P","product":{"product_id":"P1","name":"V P"}}]}]},
"vulnerabilities":[{"cve":"CVE-1","product_status":{"known_affected":["P1"]},"scores":[{"products":["P1"],"cvss_v3":{"version":"3.1","baseScore":%s}}]}]}`

func TestParseHostile(t *testing.T) {
	ok := []byte(strings.Replace(minimal, "%s", "5.0", 1))
	if _, err := Parse(ok); err != nil {
		t.Fatalf("minimal: %v", err)
	}
	t.Run("oversized", func(t *testing.T) {
		if _, err := ParseWithLimits(ok, Limits{MaxBytes: 64}); !errors.Is(err, jsonguard.ErrTooLarge) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("deep", func(t *testing.T) {
		deep := `{"document":` + strings.Repeat(`{"a":`, 200) + `1` + strings.Repeat(`}`, 200) + `}`
		if _, err := Parse([]byte(deep)); !errors.Is(err, jsonguard.ErrTooDeep) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("deep product tree", func(t *testing.T) {
		tree := strings.Repeat(`{"category":"vendor","name":"x","branches":[`, 40) + strings.Repeat(`]}`, 40)
		doc := `{"document":{"csaf_version":"2.0","tracking":{"id":"X"}},"product_tree":{"branches":[` + tree + `]}}`
		if _, err := Parse([]byte(doc)); !errors.Is(err, jsonguard.ErrTooDeep) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("too many vulnerabilities", func(t *testing.T) {
		if _, err := ParseWithLimits(ok, Limits{MaxVulnerabilities: 0}); err != nil {
			t.Fatalf("zero means default: %v", err)
		}
		two := strings.Replace(string(ok), `"vulnerabilities":[`, `"vulnerabilities":[{"cve":"CVE-0"},`, 1)
		if _, err := ParseWithLimits([]byte(two), Limits{MaxVulnerabilities: 1}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("too many products", func(t *testing.T) {
		if _, err := ParseWithLimits(ok, Limits{MaxBranches: 1}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("branches err = %v", err)
		}
	})
	t.Run("wrong version", func(t *testing.T) {
		bad := strings.Replace(string(ok), `"csaf_version":"2.0"`, `"csaf_version":"1.2"`, 1)
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("missing id", func(t *testing.T) {
		bad := strings.Replace(string(ok), `"id":"X-1"`, `"id":"  "`, 1)
		if _, err := Parse([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("out-of-range cvss dropped", func(t *testing.T) {
		d, err := Parse([]byte(strings.Replace(minimal, "%s", "1e308", 1)))
		if err != nil {
			t.Fatal(err)
		}
		if len(d.Vulnerabilities[0].Scores) != 0 || len(d.Warnings) != 1 {
			t.Fatalf("scores=%v warnings=%v", d.Vulnerabilities[0].Scores, d.Warnings)
		}
	})
	t.Run("type mismatch", func(t *testing.T) {
		if _, err := Parse([]byte(strings.Replace(minimal, "%s", `"high"`, 1))); !errors.Is(err, jsonguard.ErrMalformed) {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("not json", func(t *testing.T) {
		for _, in := range []string{"", "null", "[]", "<html>", `{"document":null}`} {
			if _, err := Parse([]byte(in)); err == nil {
				t.Fatalf("%q parsed", in)
			}
		}
	})
}

// FuzzParse: the parser must never panic and an accepted document must carry
// an id. Seeds are the real fixtures; `go test` runs the seeds.
func FuzzParse(f *testing.F) {
	for _, name := range []string{
		"cisco-sa-phpaftershell-nov-2026-kt9pl4xe.json",
		"paloalto-csaf-cve-2024-3400.json",
		"fortinet-csaf-fg-ir-26-273.json",
		"cisco-csaf-iosxr-privesc-trimmed.json",
		"arista-csaf-advisory-225.json",
	} {
		f.Add(load(f, name))
	}
	f.Add([]byte(strings.Replace(minimal, "%s", "9.9", 1)))
	f.Add([]byte(`{"document":{"csaf_version":"2.0","tracking":{"id":"x"}},"product_tree":{"relationships":[{}]}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ParseWithLimits(data, Limits{MaxBytes: 1 << 20})
		if err == nil && d.ID == "" {
			t.Fatal("accepted document without an id")
		}
	})
}
