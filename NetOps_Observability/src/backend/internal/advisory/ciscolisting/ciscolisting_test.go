// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ciscolisting

import (
	"errors"
	"os"
	"testing"
)

func TestParseFixture(t *testing.T) {
	b, err := os.ReadFile("../testdata/psirt/cisco-publication-listing.json")
	if err != nil {
		t.Fatal(err)
	}
	pubs, err := Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	if len(pubs) != 5 {
		t.Fatalf("rows = %d", len(pubs))
	}
	idx := Index(pubs)
	php, ok := idx[Key("CISCO-SA-PHPAFTERSHELL-NOV-2026-KT9PL4XE")]
	if !ok {
		t.Fatal("case-insensitive join failed")
	}
	if php.SIR != SIRCritical || php.Workarounds == nil || *php.Workarounds ||
		php.URL != "https://sec.cloudapps.cisco.com/security/center/content/CiscoSecurityAdvisory/cisco-sa-phpaftershell-nov-2026-kT9pL4Xe" {
		t.Fatalf("php row = %+v", php)
	}
	xr := idx["cisco-sa-iosxr-privesc-bf8d5u4w"]
	if xr.SIR != SIRHigh || xr.Workarounds == nil || !*xr.Workarounds || len(xr.CVEs) != 2 {
		t.Fatalf("iosxr row = %+v", xr)
	}
	nginx := idx["cisco-sa-nginx-nov-2026-e8jska2s"]
	if len(nginx.CVEs) != 5 {
		t.Fatalf("nginx cves = %v", nginx.CVEs)
	}
}

func TestCanonicalURL(t *testing.T) {
	cases := map[string]string{
		"https://sec.cloudapps.cisco.com/security/center/x": "https://sec.cloudapps.cisco.com/security/center/x",
		"https://cisco.com/a":                               "https://cisco.com/a",
		"http://sec.cloudapps.cisco.com/x":                  "",
		"https://cisco.com.evil.example/x":                  "",
		"https://evilcisco.com/x":                           "",
		"https://user@sec.cloudapps.cisco.com/x":            "",
		"javascript:alert(1)":                               "",
		"":                                                  "",
	}
	for in, want := range cases {
		if got := CanonicalURL(in); got != want {
			t.Errorf("CanonicalURL(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestNormalizeSIRClosedSet(t *testing.T) {
	for in, want := range map[string]string{"Critical": SIRCritical, "HIGH": SIRHigh, "Informational": SIRInformational, "Severe": "", "": ""} {
		if got := NormalizeSIR(in); got != want {
			t.Errorf("NormalizeSIR(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseHostile(t *testing.T) {
	if _, err := Parse([]byte(`{"identifier":"x"}`)); err == nil {
		t.Fatal("object accepted as a listing")
	}
	if _, err := Parse([]byte(`null`)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("null err = %v", err)
	}
	pubs, err := Parse([]byte(`[{"identifier":""},{"identifier":"cisco-sa-a","severity":"Bogus","workarounds":"maybe"}]`))
	if err != nil || len(pubs) != 1 || pubs[0].SIR != "" || pubs[0].Workarounds != nil {
		t.Fatalf("pubs = %+v err = %v", pubs, err)
	}
	idx := Index([]Publication{{Identifier: "A", LastPublished: "2026-01-02", SIR: SIRHigh}, {Identifier: "a", LastPublished: "2026-01-01", SIR: SIRLow}})
	if idx["a"].SIR != SIRHigh {
		t.Fatal("newest duplicate must win")
	}
}
