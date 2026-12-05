// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package predicates

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"testing/fstest"

	"netops/backend/internal/vendorprofile"
)

func shippedOpts() LoadOptions {
	reg := vendorprofile.Default()
	return LoadOptions{CommandExists: func(id string) bool { _, ok := reg.AdvisoryShowCommand(id); return ok }}
}

// TestShippedPredicatesLoad — the reviewed set loads, every document carries
// its vendor provenance, and every show command it names resolves to a command
// the read-only validator accepts (a shortcut id that exists, or literal text).
func TestShippedPredicatesLoad(t *testing.T) {
	s, err := LoadShipped(shippedOpts())
	if err != nil {
		t.Fatal(err)
	}
	all := s.All()
	if len(all) < 40 {
		t.Fatalf("only %d curated predicates loaded", len(all))
	}
	reg := vendorprofile.Default()
	for _, p := range all {
		if p.Provenance.Excerpt == "" || p.Provenance.Document == "" {
			t.Errorf("%s: no provenance", p.ID)
		}
		for _, c := range p.Checks {
			if c.Method == MethodShowCommand {
				text := c.Command
				if (c.CommandID == "") == (c.Command == "") {
					t.Errorf("%s: a show check must carry exactly one of a shortcut id or command text", p.ID)
				}
				if c.CommandID != "" {
					cmd, ok := reg.AdvisoryShowCommand(c.CommandID)
					if !ok {
						t.Errorf("%s: shortcut %s does not exist", p.ID, c.CommandID)
					}
					text = cmd.Command
				}
				if err := vendorprofile.ValidateAdvisoryShowCommand(text); err != nil {
					t.Errorf("%s: %v", p.ID, err)
				}
			}
		}
		for _, a := range p.AdvisoryIDs {
			got, ok := s.Lookup(strings.ToUpper(a))
			if !ok || got != p {
				t.Errorf("%s: lookup of %s (case-folded) failed", p.ID, a)
			}
		}
	}
	// The five KEV / critical advisories that match the lab's IOS-XE 17.3.2
	// cEdges (owner's first curation scope) are all covered.
	for _, id := range []string{
		"cisco-sa-iosxe-webui-privesc-j22SaA4z", "cisco-sa-hardening-iosxe-V8NMuMZJ",
		"cisco-sa-http-code-exec-WmfP3h3O", "cisco-sa-snmp-x4LPhte", "cisco-sa-getvpn-rce-g8qR68sx",
	} {
		if _, ok := s.Lookup(id); !ok {
			t.Errorf("critical/KEV advisory %s has no curated predicate", id)
		}
	}
	again, err := LoadShipped(shippedOpts())
	if err != nil || again.Stamp() != s.Stamp() || s.Stamp() == "" {
		t.Fatalf("stamp not deterministic: %q vs %q (%v)", s.Stamp(), again.Stamp(), err)
	}
}

func goodDoc() map[string]any {
	return map[string]any{
		"schema_version": 1, "id": "acme-sa-1", "advisory_ids": []string{"ACME-SA-1"},
		"cves": []string{"CVE-2026-0001"}, "predicate_version": 1, "platforms": []string{"iosxe"},
		"confidence": "high", "summary": "Affected only when the feature is on.",
		"provenance": map[string]any{"source": "acme-csaf", "document": "2026/acme-sa-1.json", "note": "Vulnerable Products", "excerpt": "if the feature is enabled"},
		"checks": []any{map[string]any{"method": "config", "dialects": []string{"cisco-ios"},
			"exposed_when": map[string]any{"present": map[string]any{"pattern": "^feature on$"}}}},
	}
}

func loadOne(t *testing.T, docs ...map[string]any) (*Set, error) {
	t.Helper()
	fsys := fstest.MapFS{}
	for _, d := range docs {
		b, err := json.Marshal(d)
		if err != nil {
			t.Fatal(err)
		}
		fsys["d/"+d["id"].(string)+".json"] = &fstest.MapFile{Data: b}
	}
	return Load(fsys, "d", LoadOptions{CommandExists: func(id string) bool { return id == "acme.show" }})
}

func TestLoadAcceptsAValidDocument(t *testing.T) {
	s, err := loadOne(t, goodDoc())
	if err != nil {
		t.Fatal(err)
	}
	p, ok := s.Lookup("acme-sa-1")
	if !ok || p.Version != 1 || len(p.Checks) != 1 || p.Checks[0].Exposed == nil || p.Checks[0].NotConfigured != nil {
		t.Fatalf("unexpected predicate %+v", p)
	}
}

func TestLoadRefusesMalformedDocuments(t *testing.T) {
	mut := map[string]func(d map[string]any){
		"unknown top key": func(d map[string]any) { d["run"] = "x" },
		"bad schema":      func(d map[string]any) { d["schema_version"] = 2 },
		"bad id":          func(d map[string]any) { d["id"] = "Acme SA" },
		"version zero":    func(d map[string]any) { d["predicate_version"] = 0 },
		"no advisory":     func(d map[string]any) { d["advisory_ids"] = []string{} },
		"bad advisory id": func(d map[string]any) { d["advisory_ids"] = []string{"acme sa;1"} },
		"bad cve":         func(d map[string]any) { d["cves"] = []string{"CVE-26-1"} },
		"no platform":     func(d map[string]any) { d["platforms"] = []string{} },
		"bad confidence":  func(d map[string]any) { d["confidence"] = "certain" },
		"empty summary":   func(d map[string]any) { d["summary"] = " " },
		"no excerpt":      func(d map[string]any) { d["provenance"].(map[string]any)["excerpt"] = "" },
		"no checks":       func(d map[string]any) { d["checks"] = []any{} },
		"unknown method":  func(d map[string]any) { d["checks"].([]any)[0].(map[string]any)["method"] = "ssh" },
		"unknown dialect": func(d map[string]any) { d["checks"].([]any)[0].(map[string]any)["dialects"] = []string{"ios-xe"} },
		"no dialects":     func(d map[string]any) { delete(d["checks"].([]any)[0].(map[string]any), "dialects") },
		"no rules":        func(d map[string]any) { delete(d["checks"].([]any)[0].(map[string]any), "exposed_when") },
		"bad regex": func(d map[string]any) {
			d["checks"].([]any)[0].(map[string]any)["exposed_when"] = map[string]any{"present": map[string]any{"pattern": "("}}
		},
		"unknown rule key": func(d map[string]any) {
			d["checks"].([]any)[0].(map[string]any)["exposed_when"] = map[string]any{"grep": "x"}
		},
		"config w/ command": func(d map[string]any) { d["checks"].([]any)[0].(map[string]any)["command"] = "acme.show" },
		"unlisted command": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "command": "acme.reload", "dialects": []string{"cisco-ios"},
				"exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"show and command": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "command": "acme.show", "show": "show snmp user",
				"dialects": []string{"cisco-ios"}, "exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"show_command w/o either": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "dialects": []string{"cisco-ios"},
				"exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"show: tech-support": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "show": "show tech-support", "dialects": []string{"cisco-ios"},
				"exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"show: redirect filter": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "show": "show run | redirect flash:x", "dialects": []string{"cisco-ios"},
				"exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"show: not a show verb": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "show": "copy run start", "dialects": []string{"cisco-ios"},
				"exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"show: chaining": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "show": "show run ; reload", "dialects": []string{"cisco-ios"},
				"exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"config w/ show": func(d map[string]any) { d["checks"].([]any)[0].(map[string]any)["show"] = "show snmp user" },
		"statement w/ show": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "vendor_statement", "show": "show snmp user"}}
		},
		"raw command text": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "show_command", "command": "show running-config", "dialects": []string{"cisco-ios"},
				"exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
		"statement w/ rule": func(d map[string]any) {
			d["checks"] = []any{map[string]any{"method": "vendor_statement", "exposed_when": map[string]any{"present": map[string]any{"pattern": "x"}}}}
		},
	}
	for name, f := range mut {
		d := goodDoc()
		f(d)
		if _, err := loadOne(t, d); err == nil || !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: loaded (err=%v)", name, err)
		}
	}
}

func TestLoadRefusesFileNameMismatchAndDuplicates(t *testing.T) {
	fsys := fstest.MapFS{}
	b, _ := json.Marshal(goodDoc())
	fsys["d/other.json"] = &fstest.MapFile{Data: b}
	if _, err := Load(fsys, "d", LoadOptions{}); err == nil {
		t.Fatal("a document under the wrong file name loaded")
	}
	a, b2 := goodDoc(), goodDoc()
	b2["id"] = "acme-sa-2" // same advisory id keyed twice
	if _, err := loadOne(t, a, b2); err == nil || !strings.Contains(err.Error(), "already keyed") {
		t.Fatalf("a duplicate advisory key loaded (err=%v)", err)
	}
}

func TestLookupFallsBackToAnUnambiguousCVE(t *testing.T) {
	a, b := goodDoc(), goodDoc()
	b["id"], b["advisory_ids"] = "acme-sa-2", []string{"ACME-SA-2"}
	b["cves"] = []string{"CVE-2026-0001", "CVE-2026-0002"} // 0001 now ambiguous
	s, err := loadOne(t, a, b)
	if err != nil {
		t.Fatal(err)
	}
	if p, ok := s.Lookup("CVE-2026-0002"); !ok || p.ID != "acme-sa-2" {
		t.Fatalf("unambiguous CVE did not resolve: %v %v", p, ok)
	}
	if _, ok := s.Lookup("CVE-2026-0001"); ok {
		t.Fatal("an ambiguous CVE resolved to one of its advisories")
	}
	if _, ok := s.Lookup("ACME-SA-9"); ok {
		t.Fatal("an unknown advisory resolved")
	}
	var nilSet *Set
	if _, ok := nilSet.Lookup("x"); ok || nilSet.Stamp() != "none" {
		t.Fatal("nil set misbehaves")
	}
}

func TestShowOnlyNotConfiguredCheckLoads(t *testing.T) {
	d := goodDoc()
	d["checks"] = []any{map[string]any{"method": "show_command", "command": "acme.show", "dialects": []string{"cisco-ios"},
		"not_configured_when": map[string]any{"present": map[string]any{"pattern": "^Feature: Disabled$"}}}}
	s, err := loadOne(t, d)
	if err != nil {
		t.Fatal(err)
	}
	p, _ := s.Lookup("acme-sa-1")
	if p.Checks[0].Exposed != nil || p.Checks[0].NotConfigured == nil || p.Checks[0].CommandID != "acme.show" {
		t.Fatalf("unexpected check %+v", p.Checks[0])
	}
}

// TestShowCommandByTextLoadsWithoutAShortcut — owner 2026-12-03: a predicate
// may carry ANY read-only show command as text; it needs no vendor-profile row
// (no CommandExists at all), only the rule-based validator's approval.
func TestShowCommandByTextLoadsWithoutAShortcut(t *testing.T) {
	d := goodDoc()
	d["checks"] = []any{map[string]any{"method": "show_command", "show": "show running-config | include ip http",
		"dialects":     []string{"cisco-ios"},
		"exposed_when": map[string]any{"present": map[string]any{"pattern": "^ip http server$"}}}}
	b, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	s, err := Load(fstest.MapFS{"d/acme-sa-1.json": &fstest.MapFile{Data: b}}, "d", LoadOptions{})
	if err != nil {
		t.Fatal(err)
	}
	p, _ := s.Lookup("acme-sa-1")
	c := p.Checks[0]
	if c.Command != "show running-config | include ip http" || c.CommandID != "" || c.Exposed == nil {
		t.Fatalf("unexpected check %+v", c)
	}
}
