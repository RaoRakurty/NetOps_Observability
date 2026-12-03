// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package vendorprofile

import (
	"slices"
	"strings"
	"testing"
)

func goodSource() map[string]any {
	return map[string]any{
		"id": "acme-csaf", "kind": "csaf", "role": "primary",
		"url":            "https://psirt.acme.example/.well-known/csaf/",
		"fetch_prefixes": []string{"https://psirt.acme.example/.well-known/csaf/"},
		"human_url":      "https://psirt.acme.example/",
		"index":          "changes_csv", "ua": "go_default", "cadence": "6h",
		"delta": []string{"etag", "changes_csv_ts"}, "auth": "none",
		"redistribution": "tlp_clear", "platforms": []string{"acmeos"},
		"product_hints": map[string]any{"acmeos": []string{"AcmeOS"}, "_other": []string{"Acme Cloud"}},
		"confidence":    "verified_live", "verified_at": "2026-12-02",
	}
}

func docWithSources(srcs ...map[string]any) map[string]any {
	doc := goodDoc()
	list := make([]any, 0, len(srcs))
	for _, s := range srcs {
		list = append(list, s)
	}
	doc["advisory_sources"] = list
	return doc
}

func TestAdvisorySourcesLoadAndClone(t *testing.T) {
	ref := map[string]any{"id": "acme-cve5", "kind": "cve5", "role": "backstop", "url": "ref:cve5", "auth": "none",
		"match": map[string]any{"cve5_assigners": []string{"acme"}, "cve5_vendors": []string{"Acme", "Acme Inc."}}}
	reg, err := loadDoc(t, docWithSources(goodSource(), ref))
	if err != nil {
		t.Fatal(err)
	}
	srcs := reg.AdvisorySources("acme")
	if len(srcs) != 2 || srcs[0].ID != "acme-csaf" || srcs[1].Match == nil || !slices.Equal(srcs[1].Match.CVE5Vendors, []string{"Acme", "Acme Inc."}) {
		t.Fatalf("sources = %+v", srcs)
	}
	if target, ok := srcs[1].Ref(); !ok || target != "cve5" {
		t.Fatalf("ref = %q %v", target, ok)
	}
	// Callers get copies: mutating one never changes the registry.
	srcs[0].FetchPrefixes[0] = "https://evil.example/"
	srcs[0].ProductHints["acmeos"][0] = "x"
	srcs[1].Match.CVE5Vendors[0] = "x"
	again := reg.AdvisorySources("acme")
	if again[0].FetchPrefixes[0] != "https://psirt.acme.example/.well-known/csaf/" || again[0].ProductHints["acmeos"][0] != "AcmeOS" || again[1].Match.CVE5Vendors[0] != "Acme" {
		t.Fatal("AdvisorySources leaked registry state")
	}
	if rec, ok := reg.Vendor("acme"); !ok || len(rec.AdvisorySources) != 2 {
		t.Fatalf("vendor record sources = %+v", rec.AdvisorySources)
	}
	if reg.AdvisorySources("nobody") != nil {
		t.Fatal("unknown vendor has sources")
	}
}

func TestAdvisorySourcesRejected(t *testing.T) {
	cases := map[string]func(s map[string]any){
		"credentialed":         func(s map[string]any) { s["auth"] = "oauth2" },
		"missing auth":         func(s map[string]any) { delete(s, "auth") },
		"plain http":           func(s map[string]any) { s["url"] = "http://psirt.acme.example/" },
		"userinfo":             func(s map[string]any) { s["url"] = "https://u:p@psirt.acme.example/" },
		"http fetch prefix":    func(s map[string]any) { s["fetch_prefixes"] = []string{"http://psirt.acme.example/"} },
		"csaf without prefix":  func(s map[string]any) { delete(s, "fetch_prefixes") },
		"bad kind":             func(s map[string]any) { s["kind"] = "scrape" },
		"bad role":             func(s map[string]any) { s["role"] = "boss" },
		"bad delta":            func(s map[string]any) { s["delta"] = []string{"vibes"} },
		"bad id":               func(s map[string]any) { s["id"] = "Acme CSAF" },
		"bad cadence":          func(s map[string]any) { s["cadence"] = "5m" },
		"bad verified_at":      func(s map[string]any) { s["verified_at"] = "yesterday" },
		"unknown platform":     func(s map[string]any) { s["platforms"] = []string{"nx-os"} },
		"unknown hint key":     func(s map[string]any) { s["product_hints"] = map[string]any{"nx-os": []string{"x"}} },
		"empty hint":           func(s map[string]any) { s["product_hints"] = map[string]any{"_x": []string{}} },
		"unknown field":        func(s map[string]any) { s["password"] = "hunter2" },
		"javascript human url": func(s map[string]any) { s["human_url"] = "javascript:alert(1)" },
	}
	for name, mutate := range cases {
		s := goodSource()
		mutate(s)
		if _, err := loadDoc(t, docWithSources(s)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := loadDoc(t, docWithSources(goodSource(), goodSource())); err == nil || !strings.Contains(err.Error(), "duplicate") {
		t.Errorf("duplicate id: %v", err)
	}
}

func TestAdvisorySourceRefs(t *testing.T) {
	other := goodDoc()
	other["vendor"], other["display_name"] = "zeta", "Zeta"
	other["detection"] = map[string]any{"sysobjectid_prefixes": []string{"1.3.6.1.4.1.99998"}}
	other["profiles"] = []any{}
	ref := func(id, url string) map[string]any {
		return map[string]any{"id": id, "kind": "csaf", "role": "primary", "url": url, "auth": "none"}
	}
	withSrc := func(doc map[string]any, srcs ...map[string]any) map[string]any {
		out := map[string]any{}
		for k, v := range doc {
			out[k] = v
		}
		list := make([]any, 0, len(srcs))
		for _, s := range srcs {
			list = append(list, s)
		}
		out["advisory_sources"] = list
		return out
	}
	// A cross-vendor reference to a defining entry, and a chain through a ref.
	if _, err := loadDocs(t, docWithSources(goodSource(), ref("acme-cve5", "ref:cve5")),
		withSrc(other, ref("acme-csaf", "ref:acme/acme-csaf"), ref("zeta-cve5", "ref:acme/acme-cve5"))); err != nil {
		t.Fatalf("valid refs rejected: %v", err)
	}
	bad := map[string][]map[string]any{
		"dangling":       {withSrc(other, ref("x", "ref:acme/nope"))},
		"unknown global": {withSrc(other, ref("x", "ref:global/nvd-scrape"))},
		"bare ref":       {withSrc(other, ref("x", "ref:somewhere"))},
		"cycle":          {withSrc(other, ref("a", "ref:zeta/b"), ref("b", "ref:zeta/a"))},
		"global redefined": {withSrc(other, map[string]any{"id": "kev", "kind": "kev", "role": "enrich",
			"url": "https://kev.example/", "auth": "none"})},
	}
	for name, docs := range bad {
		if _, err := loadDocs(t, append([]map[string]any{goodDoc()}, docs...)...); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	dup := goodSource()
	delete(dup, "platforms")
	dup["product_hints"] = map[string]any{"_x": []string{"y"}}
	if _, err := loadDocs(t, docWithSources(goodSource()), withSrc(other, dup)); err == nil || !strings.Contains(err.Error(), "defined by both") {
		t.Errorf("cross-vendor duplicate definition: %v", err)
	}
	if !slices.Equal(GlobalAdvisorySourceIDs(), []string{"cve5", "kev", "osv-debian", "osv-linux"}) {
		t.Fatalf("globals = %v", GlobalAdvisorySourceIDs())
	}
}

// TestShippedAdvisorySources pins the catalog that ships in the embedded
// profiles (docs/design/psirt-source-catalog.md §8): every profile family has
// at least one source, none needs credentials, and the corrections recorded in
// the catalog hold (Huawei is not a CSAF source; Arista and HPE Aruba are).
func TestShippedAdvisorySources(t *testing.T) {
	reg := Default()
	for _, v := range reg.VendorIDs() {
		srcs := reg.AdvisorySources(v)
		if v == "generic" {
			continue
		}
		if len(srcs) == 0 {
			t.Errorf("vendor %q ships no advisory_sources", v)
		}
		for _, s := range srcs {
			if s.Auth != "none" {
				t.Errorf("%s/%s needs auth %q", v, s.ID, s.Auth)
			}
		}
	}
	kinds := func(v string) map[string]bool {
		m := map[string]bool{}
		for _, s := range reg.AdvisorySources(v) {
			m[s.Kind] = true
		}
		return m
	}
	if kinds("huawei")["csaf"] {
		t.Error("Huawei CSAF needs an account; it must not be catalogued as a csaf source")
	}
	if !kinds("arista")["rss_csaf"] || !kinds("aruba")["csaf"] || !kinds("cisco")["cisco_listing"] {
		t.Errorf("expected arista rss_csaf, aruba csaf, cisco listing: %v %v %v", kinds("arista"), kinds("aruba"), kinds("cisco"))
	}
	for _, s := range reg.AdvisorySources("cisco") {
		if s.ID == "cisco-csaf" && !slices.Equal(s.Platforms, []string{"ios", "ios_xe", "ios_xr", "nx-os", "asa"}) {
			t.Errorf("cisco-csaf platforms = %v", s.Platforms)
		}
	}
}
