// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package kev

import (
	"errors"
	"os"
	"strings"
	"testing"
)

func TestParseFixture(t *testing.T) {
	b, err := os.ReadFile("../testdata/psirt/cisa-kev-trimmed.json")
	if err != nil {
		t.Fatal(err)
	}
	c, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if c.CatalogVersion != "2026.11.30" || len(c.Entries) != 3 || c.Dropped != 0 {
		t.Fatalf("catalog = %q entries=%d dropped=%d", c.CatalogVersion, len(c.Entries), c.Dropped)
	}
	idx := c.Index()
	e, ok := idx["CVE-2024-3400"]
	if !ok || e.VendorProject != "Palo Alto Networks" || e.DateAdded != "2024-04-12" || e.DueDate == "" || e.RequiredAction == "" {
		t.Fatalf("CVE-2024-3400 = %+v ok=%v", e, ok)
	}
	if _, ok := idx["CVE-2026-76418"]; !ok {
		t.Fatal("Cisco ASA CVE-2026-76418 missing")
	}
	if e.KnownRansomwareCampaignUse == "" {
		t.Fatal("knownRansomwareCampaignUse not parsed")
	}
	for i := 1; i < len(c.Entries); i++ {
		if c.Entries[i-1].CVEID >= c.Entries[i].CVEID {
			t.Fatal("entries not sorted")
		}
	}
}

func TestNormalizeCVE(t *testing.T) {
	cases := map[string]string{
		"CVE-2024-3400":     "CVE-2024-3400",
		" cve-2026-126714 ": "CVE-2026-126714",
		"CVE-2024-34":       "",
		"CVE-20X4-3400":     "",
		"CVE-2024_3400":     "",
		"GHSA-xxxx":         "",
		"CVE-2024-3400; rm": "",
	}
	for in, want := range cases {
		if got := NormalizeCVE(in); got != want {
			t.Errorf("NormalizeCVE(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseHostile(t *testing.T) {
	if _, err := Parse([]byte(`{"title":"x"}`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("empty catalog err = %v", err)
	}
	c, err := Parse([]byte(`{"catalogVersion":"1","vulnerabilities":[{"cveID":"bogus"},{"cveID":"CVE-2024-0001"}]}`))
	if err != nil || len(c.Entries) != 1 || c.Dropped != 1 {
		t.Fatalf("malformed id handling: %v %+v", err, c)
	}
	deep := `{"catalogVersion":"1","vulnerabilities":[` + strings.Repeat("[", 20) + strings.Repeat("]", 20) + `]}`
	if _, err := Parse([]byte(deep)); err == nil {
		t.Fatal("deep catalog accepted")
	}
}
