// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"maps"
	"strings"
	"testing"
)

// check_isolation_test.go — two checks of one address never share a recovery. The probe, the
// destination and the port are the same; the network, schedule, resolver, site or target is not.

func failingCheck(at string, who map[string]any) map[string]any {
	s := checkRow("probe_loss", at, who)
	s["signal_id"] = "loss-" + at + attrStr(s["attrs"], "vrf") + attrStr(s["attrs"], "schedule_id")
	return s
}

func healthyCheck(at string, who map[string]any) map[string]any {
	all := map[string]any{}
	maps.Copy(all, who)
	return passed(at, all)
}

func TestOneCheckNeverRecoversAnother(t *testing.T) {
	pairs := map[string][2]map[string]any{
		"network":     {{"vrf": "VRF-PAYMENTS"}, {"vrf": "VRF-GUEST"}},
		"schedule":    {{"schedule_id": "s1"}, {"schedule_id": "s2"}},
		"resolver":    {{"dns_server": "10.0.0.53"}, {"dns_server": "10.0.0.54"}},
		"site":        {{"site_id": "dallas"}, {"site_id": "austin"}},
		"target":      {{"target_id": "t1"}, {"target_id": "t2"}},
		"port":        {{"target": "10.9.0.20:443"}, {"target": "10.9.0.20:8443"}},
		"protocol":    {{"probe_kind": "tcp"}, {"probe_kind": "http"}},
		"seam":        {{"seam_id": "a"}, {"seam_id": "b"}},
		"purpose":     {{"signal_purpose": "wan"}, {"signal_purpose": "app"}},
		"one unnamed": {{"vrf": "VRF-PAYMENTS"}, {}},
	}
	for name, p := range pairs {
		for _, way := range []struct {
			name        string
			back, fails map[string]any
		}{{"first recovers", p[0], p[1]}, {"second recovers", p[1], p[0]}} {
			for _, order := range []string{"recovering check first", "failing check first"} {
				t.Run(name+"/"+way.name+"/"+order, func(t *testing.T) {
					a, b := failingCheck("18:12:00", way.back), failingCheck("18:12:01", way.fails)
					if order == "failing check first" {
						a, b = failingCheck("18:12:01", way.back), failingCheck("18:12:00", way.fails)
					}
					ra, brief := recoveryOf([]map[string]any{a, b}, healthyCheck("18:16:00", way.back))
					if ra.Confirmed || ra.Service.State != "partial" {
						t.Errorf("one of two checks recovered: confirmed=%v service=%s (%s)", ra.Confirmed, ra.Service.State, ra.Service.Basis)
					}
					if brief.Incident.State != "partial" {
						t.Errorf("state %q, want partial: %s", brief.Incident.State, brief.Now.Text)
					}
					if strings.HasPrefix(brief.Subject, "Recovered") {
						t.Errorf("subject says it is over: %q", brief.Subject)
					}
					// In a case of its own each check keeps its own state.
					if own, _ := recoveryOf([]map[string]any{a}, healthyCheck("18:16:00", way.back)); !own.Confirmed {
						t.Error("the check that recovered is not recovered in its own case")
					}
					if other, _ := recoveryOf([]map[string]any{b}, healthyCheck("18:16:00", way.back)); other.Confirmed && name != "one unnamed" {
						t.Error("the recovery of another check closes this case")
					}
				})
			}
		}
	}
}

func TestBothChecksBackIsRecovered(t *testing.T) {
	pay, guest := map[string]any{"vrf": "VRF-PAYMENTS"}, map[string]any{"vrf": "VRF-GUEST"}
	ra, b := recoveryOf([]map[string]any{failingCheck("18:12:00", pay), failingCheck("18:12:00", guest)}, healthyCheck("18:16:00", pay), healthyCheck("18:17:00", guest))
	if !ra.Confirmed || b.Incident.State != "recovered" {
		t.Errorf("both came back: confirmed=%v state=%q", ra.Confirmed, b.Incident.State)
	}
}

// The reader is told which of the two still fails.
func TestPartialRecoveryNamesTheNetwork(t *testing.T) {
	pay, guest := map[string]any{"vrf": "VRF-PAYMENTS"}, map[string]any{"vrf": "VRF-GUEST"}
	_, b := recoveryOf([]map[string]any{failingCheck("18:12:00", pay), failingCheck("18:12:00", guest)}, healthyCheck("18:16:00", pay))
	back, open, ok := strings.Cut(b.Now.Text, " recovered;")
	if !ok || !strings.Contains(back, "VRF-PAYMENTS") || strings.Contains(back, "VRF-GUEST") || !strings.Contains(open, "VRF-GUEST") {
		t.Errorf("which check is back is not said: %q", b.Now.Text)
	}
}

// A recovery that does not say which network it ran in is ambiguous, and clears neither.
func TestAmbiguousRecoveryClearsNothing(t *testing.T) {
	pay, guest := map[string]any{"vrf": "VRF-PAYMENTS"}, map[string]any{"vrf": "VRF-GUEST"}
	ra, b := recoveryOf([]map[string]any{failingCheck("18:12:00", pay), failingCheck("18:12:00", guest)}, healthyCheck("18:16:00", nil))
	if ra.Service.State == "partial" || ra.Confirmed || b.Incident.State == "recovered" || b.Incident.State == "partial" {
		t.Errorf("an unnamed recovery cleared a named check: %s, %q", ra.Service.State, b.Now.Text)
	}
}
