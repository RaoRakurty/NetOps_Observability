// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secapi

// rules_test.go — the catalog's contract with the registries it is assembled
// from, and with the bus vocabulary the Exposure Story query filters on.

import (
	"encoding/json"
	"testing"

	"netops/backend/internal/advisory"
	"netops/backend/internal/hardening"
	"netops/backend/internal/secbus"
)

// TestCatalogCoversEveryShippedRule is the anti-drift guard: the page lists what
// ships. A hand-maintained list would let a detection fire while being invisible
// (or be listed while not existing) — both of which make the enable toggle a
// lie about what is running.
func TestCatalogCoversEveryShippedRule(t *testing.T) {
	cat := Catalog()
	ids := CatalogIDs()

	hc := hardening.DefaultCatalog()
	want := hc.Len() + 2 // +2 advisory providers
	if len(cat) != want {
		t.Fatalf("catalog holds %d entries, the registries ship %d", len(cat), want)
	}
	for _, r := range hc.Rules() {
		if !ids[r.ID] {
			t.Errorf("hardening rule %q is not in the catalog", r.ID)
		}
	}
	for _, p := range hc.Probes() {
		if !ids[p.ID] {
			t.Errorf("exposure probe %q is not in the catalog", p.ID)
		}
	}
	for _, src := range []string{advisory.SourceOfflineFeed, advisory.SourceCiscoOpenVuln} {
		if !ids[src] {
			t.Errorf("advisory provider %q is not in the catalog", src)
		}
	}
}

// TestCatalogFieldsAreHonest pins the derived fields. Seam-awareness is read off
// the registries rather than hand-assigned.
func TestCatalogFieldsAreHonest(t *testing.T) {
	seamAware := 0
	for _, r := range Catalog() {
		switch r.Family {
		case FamilyHardening, FamilyExposure, FamilyAdvisory:
		default:
			t.Errorf("rule %s has unknown family %q", r.RuleID, r.Family)
		}
		if r.Fidelity != FidelityHigh {
			t.Errorf("rule %s has unknown fidelity %q", r.RuleID, r.Fidelity)
		}
		if r.SeamAware {
			seamAware++
			if r.Family != FamilyExposure {
				t.Errorf("rule %s claims seam awareness outside the exposure family", r.RuleID)
			}
		}
		if !r.Enabled {
			t.Errorf("the shipped catalog must default every rule ENABLED; %s is off", r.RuleID)
		}
	}
	if seamAware == 0 {
		t.Error("no seam-aware entries — the §5e exposure probes are missing from the catalog")
	}
}

// TestCatalogCarriesNoThreatRule pins the 2026-12-02 removal: no threat-family
// id is served, a stored override for one is ignored by Apply, and a write
// naming one is refused (CatalogIDs).
func TestCatalogCarriesNoThreatRule(t *testing.T) {
	retired := []string{
		"flow-beaconing", "flow-exfil-egress", "flow-scan-fanout",
		"log-logging-disabled", "log-buffer-cleared", "log-offhours-config-change",
		"log-new-local-user", "log-privilege-escalation", "log-gre-tunnel",
		"log-aaa-tampering", "log-boot-image-change", "detection-window-unassessed",
	}
	ids := CatalogIDs()
	states := map[string]bool{}
	for _, id := range retired {
		if ids[id] {
			t.Errorf("retired threat rule %q is still in the catalog", id)
		}
		states[id] = false
	}
	for _, r := range Catalog() {
		if r.Family == "threat" {
			t.Errorf("rule %s is in the retired threat family", r.RuleID)
		}
	}
	if got, want := len(Apply(Catalog(), states)), len(Catalog()); got != want {
		t.Errorf("a stored override for a retired rule changed the catalog size: %d → %d", want, got)
	}
}

// TestSecuritySignalKindsMatchTheBus pins the string literals in rules.go equal
// to the secbus vocabulary. secbus is a leaf producer nothing in the core
// imports, so the production code cannot import it — but a TEST can, and this
// is the only thing standing between a renamed kind and an Exposure Story page
// that is silently, permanently empty.
func TestSecuritySignalKindsMatchTheBus(t *testing.T) {
	want := []string{secbus.KindPosture, secbus.KindExposure}
	if len(SecuritySignalKinds) != len(want) {
		t.Fatalf("SecuritySignalKinds has %d entries, secbus defines %d", len(SecuritySignalKinds), len(want))
	}
	for i, k := range want {
		if SecuritySignalKinds[i] != k {
			t.Errorf("SecuritySignalKinds[%d] = %q, secbus says %q", i, SecuritySignalKinds[i], k)
		}
	}
}

func TestApplyIgnoresUnknownRuleIDs(t *testing.T) {
	cat := Catalog()
	got := Apply(cat, map[string]bool{"a-rule-that-was-retired": false})
	if len(got) != len(cat) {
		t.Fatalf("Apply changed the catalog size: %d → %d", len(cat), len(got))
	}
	for _, r := range got {
		if !r.Enabled {
			t.Fatalf("an unknown override disabled %s", r.RuleID)
		}
	}
}

// TestRulesJSONGoldenShape pins the exact key set and value types the Detection
// Rules page decodes, one representative per family. A field renamed, dropped or
// re-typed here is a UI break, and the frontend cannot fail this build — so the
// backend fails it instead.
func TestRulesJSONGoldenShape(t *testing.T) {
	raw, err := json.Marshal(Apply(Catalog(), nil))
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	var rows []map[string]any
	if err := json.Unmarshal(raw, &rows); err != nil {
		t.Fatalf("decode: %v", err)
	}
	// Every row: the five always-present keys, and nothing else.
	base := map[string]string{
		"rule_id": "string", "family": "string", "enabled": "bool",
		"fidelity": "string", "seam_aware": "bool",
	}
	seenFamily := map[string]bool{}
	for _, row := range rows {
		for k, want := range base {
			v, ok := row[k]
			if !ok {
				t.Fatalf("row %v is missing required key %q", row["rule_id"], k)
			}
			switch want {
			case "string":
				if _, ok := v.(string); !ok {
					t.Errorf("row %v: %s = %T, want string", row["rule_id"], k, v)
				}
			case "bool":
				if _, ok := v.(bool); !ok {
					t.Errorf("row %v: %s = %T, want bool", row["rule_id"], k, v)
				}
			}
		}
		for k := range row {
			if _, ok := base[k]; !ok {
				t.Errorf("row %v carries unexpected key %q — the page decodes a closed shape", row["rule_id"], k)
			}
		}
		seenFamily[row["family"].(string)] = true
	}
	for _, f := range []string{FamilyHardening, FamilyExposure, FamilyAdvisory} {
		if !seenFamily[f] {
			t.Errorf("the serialized catalog carries no %s rule", f)
		}
	}

	// The exact byte shape of one hardening row — a body the production page
	// was observed to receive.
	one := func(id string) string {
		for _, r := range Apply(Catalog(), nil) {
			if r.RuleID == id {
				b, err := json.Marshal(r)
				if err != nil {
					t.Fatalf("marshal %s: %v", id, err)
				}
				return string(b)
			}
		}
		t.Fatalf("rule %s is not in the catalog", id)
		return ""
	}
	for id, want := range map[string]string{
		"bootp-server": `{"rule_id":"bootp-server","family":"hardening","enabled":true,"fidelity":"high","seam_aware":false}`,
	} {
		if got := one(id); got != want {
			t.Errorf("golden shape drift for %s:\n got %s\nwant %s", id, got, want)
		}
	}
}
