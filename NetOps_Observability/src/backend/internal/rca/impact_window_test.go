// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import "testing"

// A case beside recorded user errors must not say that nothing was measured to be
// wrong, even when those errors are not linked to it (2026-12-25).
func TestUnlinkedErrorsAreNotNoImpact(t *testing.T) {
	at := "2026-07-12 18:00:00"
	meta := testMeta("open", "confirmed", "sig.ent.access.uplink-down",
		testHyp("sig.ent.access.uplink-down", 0.9, "confirmed", []string{"interface_down"}, nil, nil, "netops", false))
	base := []map[string]any{
		testSig("interface_down", "control_plane", "lan-sw1", "interface", "lan-sw1:Gi0/1", "high", at, true, nil),
		testSig("probe_rtt", "active_probe", "prober-1", "path", "prober-1->10.10.1.1", "info", at, false, nil),
		testSig("flow_volume", "passive_flow", "exp-1", "interface", "if1", "info", at, false, nil),
	}
	users := testSig("lb_5xx", "passive_flow", "lb-1", "app", "crm", "crit", at, false, nil)
	check := testSig("probe_loss", "active_probe", "prober-2", "path", "prober-2->10.10.1.9", "crit", at, false,
		map[string]any{"probe_scope": "customer_path", "value": 100.0})
	for name, c := range map[string]struct {
		extra      []map[string]any
		user, test string
	}{
		"clean window":          {nil, ImpactNoneDetected, ImpactNoneDetected},
		"unlinked user errors":  {[]map[string]any{users}, ImpactNotObservable, ImpactNoneDetected},
		"unlinked failed check": {[]map[string]any{check}, ImpactNoneDetected, ImpactNotObservable},
	} {
		t.Run(name, func(t *testing.T) {
			rep := buildTestReport(t, meta, append(append([]map[string]any{}, base...), c.extra...))
			if rep.States.ImpactRealUser != c.user || rep.States.ImpactSynthetic != c.test {
				t.Errorf("users %s, checks %s; want %s, %s", rep.States.ImpactRealUser, rep.States.ImpactSynthetic, c.user, c.test)
			}
			if len(c.extra) > 0 && rep.States.Impact == ImpactNoneDetected {
				t.Error("the case says no impact was measured")
			}
		})
	}
}
