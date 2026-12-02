// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cverecord

import (
	"errors"
	"os"
	"strings"
	"testing"

	"netops/backend/internal/advisory/jsonguard"
)

func fixture(t testing.TB) []byte {
	t.Helper()
	b, err := os.ReadFile("../testdata/psirt/cverecord-CVE-2024-21591.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseJuniperRecord(t *testing.T) {
	r, err := Parse(fixture(t))
	if err != nil {
		t.Fatal(err)
	}
	if r.ID != "CVE-2024-21591" || r.Assigner != "juniper" || r.State != "PUBLISHED" {
		t.Fatalf("meta = %+v", r)
	}
	if r.CNA.SourceAdvisory != "JSA75729" || !strings.Contains(r.CNA.Title, "J-web") {
		t.Fatalf("cna = %q / %q", r.CNA.SourceAdvisory, r.CNA.Title)
	}
	if len(r.CNA.Affected) != 1 {
		t.Fatalf("affected = %d", len(r.CNA.Affected))
	}
	a := r.CNA.Affected[0]
	if a.Vendor != "Juniper Networks" || a.Product != "Junos OS" || a.DefaultStatus != "unaffected" || len(a.Platforms) != 2 {
		t.Fatalf("affected = %+v", a)
	}
	if len(a.Versions) != 8 || a.Versions[0].Version != "0" || a.Versions[0].LessThan != "20.4R3-S9" || a.Versions[0].Status != "affected" {
		t.Fatalf("versions = %+v", a.Versions)
	}
	// Juniper writes two bounds into one lessThan.
	if a.Versions[7].LessThan != "22.4R2-S2, 22.4R3" {
		t.Fatalf("last lessThan = %q", a.Versions[7].LessThan)
	}
	if len(r.CNA.Metrics) != 1 || r.CNA.Metrics[0].CVSSv31 == nil || r.CNA.Metrics[0].CVSSv31.BaseScore != 9.8 {
		t.Fatalf("metrics = %+v", r.CNA.Metrics)
	}
	if !strings.Contains(English(r.CNA.Workarounds), "Disable J-Web") ||
		!strings.Contains(English(r.CNA.Solutions), "21.4R3-S5") ||
		!strings.Contains(English(r.CNA.Configurations), "web-management") {
		t.Fatal("workarounds/solutions/configurations missing")
	}
	if len(r.CNA.CWEs) != 1 || r.CNA.CWEs[0] != "CWE-787" {
		t.Fatalf("cwes = %v", r.CNA.CWEs)
	}
	if len(r.ADP) != 2 {
		t.Fatalf("adp = %d", len(r.ADP))
	}
	var ssvc *SSVC
	for _, c := range r.ADP {
		for _, m := range c.Metrics {
			if m.SSVC != nil {
				ssvc = m.SSVC
			}
		}
	}
	if ssvc == nil || ssvc.Exploitation != "none" || ssvc.Automatable != "yes" || ssvc.TechnicalImpact != "total" {
		t.Fatalf("CISA ADP SSVC = %+v", ssvc)
	}
}

func TestParseKEVOther(t *testing.T) {
	doc := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-2024-1"},
	"containers":{"cna":{},"adp":[{"metrics":[{"other":{"type":"kev","content":{"dateAdded":"2024-04-12"}}},
	{"other":{"type":"ssvc","content":"not-an-object"}}]}]}}`
	r, err := Parse([]byte(doc))
	if err != nil {
		t.Fatal(err)
	}
	if r.ADP[0].Metrics[0].KEVDateAdded != "2024-04-12" {
		t.Fatalf("kev = %+v", r.ADP[0].Metrics[0])
	}
	if r.ADP[0].Metrics[1].SSVC != nil {
		t.Fatal("malformed SSVC content must be dropped, not invented")
	}
}

func TestParseHostile(t *testing.T) {
	cases := map[string]string{
		"wrong type":     `{"dataType":"X","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-1"}}`,
		"wrong version":  `{"dataType":"CVE_RECORD","dataVersion":"4.0","cveMetadata":{"cveId":"CVE-1"}}`,
		"bad id":         `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"../../etc"}}`,
		"cvss as string": `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-1"},"containers":{"cna":{"metrics":[{"cvssV3_1":{"baseScore":"9"}}]}}}`,
	}
	for name, doc := range cases {
		if _, err := Parse([]byte(doc)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	deep := strings.Repeat("[", 64) + strings.Repeat("]", 64)
	if _, err := Parse([]byte(deep)); !errors.Is(err, jsonguard.ErrTooDeep) {
		t.Fatalf("deep err = %v", err)
	}
	many := `{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-1"},"containers":{"cna":{"affected":[` +
		strings.TrimSuffix(strings.Repeat(`{},`, maxList+1), ",") + `]}}}`
	if _, err := Parse([]byte(many)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("over-count err = %v", err)
	}
	// Out-of-range score is dropped, not trusted.
	r, err := Parse([]byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-1"},"containers":{"cna":{"metrics":[{"cvssV3_1":{"baseScore":99}}]}}}`))
	if err != nil || r.CNA.Metrics[0].CVSSv31 != nil {
		t.Fatalf("out-of-range score: %v %+v", err, r)
	}
}

func FuzzParse(f *testing.F) {
	f.Add(fixture(f))
	f.Add([]byte(`{"dataType":"CVE_RECORD","dataVersion":"5.1","cveMetadata":{"cveId":"CVE-1"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		r, err := Parse(data)
		if err == nil && !strings.HasPrefix(r.ID, "CVE-") {
			t.Fatal("accepted record without a CVE id")
		}
	})
}
