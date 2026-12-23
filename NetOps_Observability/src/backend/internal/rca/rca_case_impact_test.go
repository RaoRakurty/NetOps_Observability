// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"math/rand/v2"
	"testing"

	"netops/backend/internal/ticketing"
)

// CaseImpactOf must say exactly what the RCA report says: incident priority
// reads it (governance policy 3).
func assertImpactParity(t *testing.T, name string, meta map[string]any, sigs []map[string]any) ImpactStates {
	t.Helper()
	rep := BuildReport(ReportInput{ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Meta: meta, Signals: deepCopySignals(sigs),
		Policy: ticketing.DefaultIncidentPolicy("t1"), Now: rcaTestNow})
	got := CaseImpactOf(meta, deepCopySignals(sigs), rcaTestNow)
	want := ImpactStates{Synthetic: rep.States.ImpactSynthetic, RealUser: rep.States.ImpactRealUser, Overall: rep.States.Impact}
	if got != want {
		t.Fatalf("%s: CaseImpactOf=%+v report=%+v signals=%v", name, got, want, sigs)
	}
	return got
}

// impactCorpus is a seeded corpus over every kind of evidence the axes read.
func impactCorpus(n int, visit func(i int, meta map[string]any, sigs []map[string]any)) {
	// #nosec G404 -- a seeded, deterministic test corpus, not a secret.
	rng := rand.New(rand.NewPCG(20261223, 3))
	type ev struct{ kind, lane, entity, scope string }
	evs := []ev{
		{"link_state_change", "control_plane", "interface", ""},
		{"probe_loss", "active_probe", "path", "customer_path"},
		{"probe_loss", "active_probe", "path", "underlay"},
		{"probe_rtt_anomaly", "active_probe", "path", "customer_path"},
		{"synthetic_http_fail", "active_probe", "app", "customer_path"},
		{"lb_5xx", "device_telemetry", "app", ""},
		{"app_latency_high", "device_telemetry", "app", ""},
		{"cloud_health", "cloud", "app", ""},
		{"cloud_health", "cloud", "device", ""},
		{"flow_volume_anomaly", "passive_flow", "path", ""},
		{"cloud_flow_log", "passive_flow", "path", ""},
	}
	tiers := []string{"undetermined", "suspected", "confirmed"}
	for i := 0; i < n; i++ {
		var sigs []map[string]any
		for k := 1 + rng.IntN(4); k > 0; k-- {
			e := evs[rng.IntN(len(evs))]
			sigs = append(sigs, testSig(e.kind, e.lane, "obs"+fmt.Sprint(rng.IntN(3)), e.entity, "x", "high",
				fmt.Sprintf("2026-07-12 18:%02d:00", rng.IntN(50)), rng.IntN(4) != 0,
				map[string]any{"probe_scope": e.scope, "value": float64(rng.IntN(101)), "signal_id": fmt.Sprintf("s-%d-%d", i, k)}))
		}
		if rng.IntN(3) == 0 { // a lane that watched the whole window and saw nothing wrong
			lane := []string{"active_probe", "passive_flow"}[rng.IntN(2)]
			for m := 0; m < 60; m++ {
				sigs = append(sigs, testSig("baseline_sample", lane, "obs9", "path", "x", "info", fmt.Sprintf("2026-07-12 18:%02d:00", m), false, nil))
			}
		}
		visit(i, testMeta([]string{"open", "closed"}[rng.IntN(2)], tiers[rng.IntN(3)], "undetermined", nil), sigs)
	}
}

func TestCaseImpactParityOnARandomCorpus(t *testing.T) {
	seen := map[string]int{}
	impactCorpus(1500, func(i int, meta map[string]any, sigs []map[string]any) {
		s := assertImpactParity(t, fmt.Sprintf("case %d", i), meta, sigs)
		seen["synthetic "+s.Synthetic]++
		seen["real "+s.RealUser]++
	})
	// The corpus must reach the states, or the parity above proves little.
	for _, want := range []string{"synthetic confirmed", "synthetic degraded", "synthetic not_observable",
		"real confirmed", "real detected", "real indicator_detected", "real not_observable"} {
		if seen[want] == 0 {
			t.Errorf("the corpus never produced %q: %v", want, seen)
		}
	}
	t.Logf("states reached: %v", seen)
}

func TestCaseImpactNamedCases(t *testing.T) {
	link := testSig("link_state_change", "control_plane", "r1", "interface", "r1:Gi1", "crit", "2026-07-12 18:00:00", true, nil)
	// Missing evidence is unknown, never "no impact".
	if s := assertImpactParity(t, "link only", testMeta("open", "confirmed", "undetermined", nil), []map[string]any{link}); s.Overall != ImpactNotObservable {
		t.Fatalf("a confirmed link fault alone says %+v about impact", s)
	}
	// Real traffic failing under an unconfirmed fault is detected, not confirmed.
	lb := testSig("lb_5xx", "device_telemetry", "lb1", "app", "crm", "high", "2026-07-12 18:01:00", true, nil)
	if s := assertImpactParity(t, "lb errors", testMeta("open", "suspected", "undetermined", nil), []map[string]any{link, lb}); s.RealUser != ImpactDetected {
		t.Fatalf("got %+v", s)
	}
	// A check that is not on a customer path measures no customer impact.
	p := testSig("probe_loss", "active_probe", "p1", "path", "p1->x", "crit", "2026-07-12 18:01:00", true, map[string]any{"probe_scope": "underlay", "value": 100.0})
	if s := assertImpactParity(t, "underlay probe", testMeta("open", "confirmed", "undetermined", nil), []map[string]any{p}); s.Synthetic != ImpactNotObservable {
		t.Fatalf("got %+v", s)
	}
}
