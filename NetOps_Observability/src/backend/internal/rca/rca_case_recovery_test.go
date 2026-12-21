// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

// CaseRecoveryOf must say exactly what the RCA report says: the time view
// reads it, and "report recovered_at == time view recovered" is the invariant
// (governance policy 5).

func deepCopySignals(in []map[string]any) []map[string]any {
	b, err := json.Marshal(in)
	if err != nil {
		panic(err)
	}
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		panic(err)
	}
	return out
}

func fmtOrEmpty(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return FmtUTC(t)
}

// assertParity compares CaseRecoveryOf with BuildReport on the same input.
func assertParity(t *testing.T, name string, meta map[string]any, sigs, later []map[string]any, unread bool) CaseRecovery {
	t.Helper()
	rep := BuildReport(ReportInput{
		ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Meta: meta, Signals: deepCopySignals(sigs),
		LaterRecoveries: deepCopySignals(later), LaterRecoveriesUnread: unread,
		Policy: ticketing.DefaultIncidentPolicy("t1"), Now: rcaTestNow,
	})
	cr := CaseRecoveryOf(meta, deepCopySignals(sigs), deepCopySignals(later), unread, rcaTestNow)
	type pair struct {
		field    string
		rep, got string
	}
	checks := []pair{
		{"first_observed", rep.Times.FirstObserved, fmtOrEmpty(cr.FirstObserved)},
		{"last_anomalous", rep.Times.LastAnomalous, fmtOrEmpty(cr.LastAnomalous)},
		{"recovered_at", rep.Times.RecoveredAt, fmtOrEmpty(cr.RecoveredAt)},
		{"recovered_captured", fmt.Sprint(rep.Times.RecoveredCaptured), fmt.Sprint(!cr.RecoveredAt.IsZero())},
		{"service_verified", fmt.Sprint(rep.Times.ServiceVerified), fmt.Sprint(cr.ServiceVerified)},
		{"component_recovered_at", rep.Times.ComponentRecoveredAt, fmtOrEmpty(cr.ComponentRecoveredAt)},
		{"duration_ms", fmt.Sprint(rep.Times.DurationMS), fmt.Sprint(cr.DurationMS)},
		{"duration_basis", rep.Times.DurationBasis, cr.DurationBasis},
		{"incident", rep.States.Incident, cr.Incident},
		{"recovery", rep.States.Recovery, cr.Recovery},
		{"recovery_basis", rep.States.RecoveryBasis, cr.RecoveryBasis},
		{"component_state", rep.States.RecoveryComponent.State, cr.ComponentState},
		{"service_state", rep.States.RecoveryService.State, cr.ServiceState},
	}
	for _, c := range checks {
		if c.rep != c.got {
			t.Errorf("%s: %s report=%q CaseRecoveryOf=%q", name, c.field, c.rep, c.got)
		}
	}
	return cr
}

// ---- named cases: positive, negative, contradictory, missing evidence ----

func probeDown(at string) map[string]any {
	return testSig("probe_loss", "active_probe", "prober", "path", "p->x", "high", "2026-07-12 "+at, true,
		map[string]any{"probe_scope": "customer_path", "signal_id": "pd-" + at})
}

func probeClear(at string) map[string]any {
	return testSig("probe_loss_clear", "active_probe", "prober", "path", "p->x", "info", "2026-07-12 "+at, false,
		map[string]any{"probe_scope": "customer_path", "clear_ts": "2026-07-12 " + at, "signal_id": "pc-" + at})
}

func at(hms string) time.Time {
	t, err := time.Parse("2006-01-02 15:04:05", "2026-07-12 "+hms)
	if err != nil {
		panic(err)
	}
	return t.UTC()
}

func closedMeta() map[string]any { return testMeta("closed", "suspected", "undetermined", nil) }

func TestCaseRecoveryPositiveComponentRecovery(t *testing.T) {
	const link = "link_state_change"
	cr := assertParity(t, "link down then up", closedMeta(),
		[]map[string]any{recDown(link, recA, "18:12:00"), recClear(link, recA, "18:15:00")}, nil, false)
	if cr.Incident != "recovered" || !cr.RecoveredAt.Equal(at("18:15:00")) {
		t.Fatalf("incident=%s recovered=%v", cr.Incident, cr.RecoveredAt)
	}
	if cr.ServiceVerified {
		t.Fatal("a link coming back is not a verified service")
	}
	if !cr.FirstObserved.Equal(at("18:12:00")) {
		t.Fatalf("onset=%v", cr.FirstObserved)
	}
}

func TestCaseRecoveryPositiveServiceVerified(t *testing.T) {
	cr := assertParity(t, "probe fails then recovers", closedMeta(),
		[]map[string]any{probeDown("18:12:00"), probeDown("18:14:00"), probeClear("18:20:00")}, nil, false)
	if !cr.ServiceVerified || cr.RecoveredAt.IsZero() {
		t.Fatalf("verified=%v recovered=%v: a failing end-to-end check that recovered verifies the service", cr.ServiceVerified, cr.RecoveredAt)
	}
}

func TestCaseRecoveryNegativeSilenceIsNotRecovery(t *testing.T) {
	const link = "link_state_change"
	cr := assertParity(t, "silence", closedMeta(),
		[]map[string]any{recDown(link, recA, "18:12:00"), recDown(link, recA, "18:13:00")}, nil, false)
	if cr.Incident != "no_longer_observed" || !cr.RecoveredAt.IsZero() || cr.Recovery != "inferred" {
		t.Fatalf("incident=%s recovered=%v recovery=%s: a closed window is not a recovery", cr.Incident, cr.RecoveredAt, cr.Recovery)
	}
}

func TestCaseRecoveryContradictoryEvidence(t *testing.T) {
	const tun = "ipsec_tunnel_status"
	// The tunnel came back while the end-to-end probe kept failing.
	cr := assertParity(t, "tunnel up, probes failing", closedMeta(),
		[]map[string]any{
			recDown(tun, recA, "18:10:00"), probeDown("18:11:00"),
			recClear(tun, recA, "18:12:00"), probeDown("18:16:00"),
		}, nil, false)
	if !cr.RecoveredAt.IsZero() || cr.ServiceVerified {
		t.Fatalf("recovered=%v verified=%v: component recovery with failing probes is not recovery", cr.RecoveredAt, cr.ServiceVerified)
	}
	// Another port's clear does not recover this port (tracker 443).
	const link = "link_state_change"
	cr = assertParity(t, "another port's clear", closedMeta(),
		[]map[string]any{recDown(link, recA, "18:12:00"), recClear(link, recB, "18:15:00")}, nil, false)
	if !cr.RecoveredAt.IsZero() {
		t.Fatal("another port's link-up recovered this incident")
	}
}

func TestCaseRecoveryMissingEvidence(t *testing.T) {
	// A standing finding has no onset: nothing dates the incident.
	cr := assertParity(t, "standing finding only", closedMeta(),
		[]map[string]any{testSig("security_posture", "security", "scanner", "device", "r1", "high", "2026-07-12 18:12:00", true, nil)}, nil, false)
	if !cr.FirstObserved.IsZero() || !cr.RecoveredAt.IsZero() {
		t.Fatalf("onset=%v recovered=%v from a standing finding", cr.FirstObserved, cr.RecoveredAt)
	}
	// The later-recovery read failed: no recovery is claimed, and the basis
	// says the read is missing.
	const link = "link_state_change"
	cr = assertParity(t, "later read unread", closedMeta(),
		[]map[string]any{recDown(link, recA, "18:12:00")}, nil, true)
	if !cr.RecoveredAt.IsZero() {
		t.Fatal("recovered with the later-recovery read missing")
	}
	// A recovery found only by the later read counts.
	cr = assertParity(t, "recovery after the window", closedMeta(),
		[]map[string]any{recDown(link, recA, "18:12:00")}, []map[string]any{recClear(link, recA, "18:40:00")}, false)
	if !cr.RecoveredAt.Equal(at("18:40:00")) {
		t.Fatalf("recovered=%v, want the later clear", cr.RecoveredAt)
	}
}

func TestCaseRecoveryNamedFixtures(t *testing.T) {
	for name, build := range map[string]func() (map[string]any, []map[string]any){
		"P-3335CF": func() (map[string]any, []map[string]any) {
			return testMeta("open", "suspected", "sig.ent.app.customer-path-degraded", nil), []map[string]any{
				testSig("synthetic_http_failure", "active_probe", "prober-fra", "app", "crm-portal", "high", "2026-07-12 18:12:00", true, map[string]any{"probe_scope": "customer_path"}),
				testSig("probe_loss", "active_probe", "prober-fra", "path", "prober-fra->crm-portal", "high", "2026-07-12 18:13:30", true, map[string]any{"probe_scope": "customer_path"}),
			}
		},
		"P-D96E4C": func() (map[string]any, []map[string]any) {
			return testMeta("open", "confirmed", "sig.ent.cloud.ipsec-tunnel-down", nil), []map[string]any{
				testSig("ipsec_tunnel_status", "control_plane", "gw-lab-1", "seam", "sm-lab-1", "crit", "2026-07-12 18:00:00", true,
					map[string]any{"attrs": `{"state":"down","seam_id":"sm-lab-1","signal_purpose":"validation"}`}),
			}
		},
	} {
		meta, sigs := build()
		assertParity(t, name, meta, sigs, nil, false)
	}
}

// ---- property: parity on a random corpus ----------------------------------

func TestCaseRecoveryParityOnARandomCorpus(t *testing.T) {
	// #nosec G404 -- a seeded, deterministic test corpus, not a secret.
	rng := rand.New(rand.NewPCG(20261220, 5))
	entities := []string{recA, recB, "r2:Gi1"}
	kinds := []string{"link_state_change", "bgp_session_status", "ipsec_tunnel_status"}
	states := []string{"open", "closed", "closed", "merged"}
	hms := func(min int) string { return fmt.Sprintf("18:%02d:%02d", min%60, rng.IntN(60)) }
	outcomes := map[string]int{}
	const cases = 1500
	for i := 0; i < cases; i++ {
		var sigs, later []map[string]any
		for n := 1 + rng.IntN(6); n > 0; n-- {
			k, e, m := kinds[rng.IntN(len(kinds))], entities[rng.IntN(len(entities))], 5+rng.IntN(40)
			switch rng.IntN(9) {
			case 0, 1, 2:
				sigs = append(sigs, recDown(k, e, hms(m)))
			case 3, 4:
				sigs = append(sigs, recClear(k, e, hms(m)))
			case 5:
				sigs = append(sigs, probeDown(hms(m)))
			case 6:
				sigs = append(sigs, probeClear(hms(m)))
			case 7: // a state-up (status lane, info, state=up)
				sigs = append(sigs, testSig(k, "control_plane", "r1", "interface", e, "info", "2026-07-12 "+hms(m), false,
					map[string]any{"attrs": `{"state":"up"}`, "signal_id": fmt.Sprintf("u-%d-%d", i, n)}))
			default: // noise: unattached, undated or a standing finding
				switch rng.IntN(3) {
				case 0:
					sigs = append(sigs, testSig(k, "control_plane", "r1", "interface", e, "high", "2026-07-12 "+hms(m), false, nil))
				case 1:
					sigs = append(sigs, testSig(k, "control_plane", "r1", "interface", e, "high", "not-a-time", true, nil))
				default:
					sigs = append(sigs, testSig("security_exposure", "security", "scanner", "device", "r1", "high", "2026-07-12 "+hms(m), true, nil))
				}
			}
		}
		if rng.IntN(3) == 0 {
			later = append(later, recClear(kinds[rng.IntN(len(kinds))], entities[rng.IntN(len(entities))], hms(50+rng.IntN(9))))
		}
		meta := testMeta(states[rng.IntN(len(states))], "suspected", "undetermined", nil)
		cr := assertParity(t, fmt.Sprintf("case %d", i), meta, sigs, later, rng.IntN(5) == 0)
		outcomes[cr.Incident+"/"+cr.Recovery]++
		if t.Failed() {
			t.Fatalf("parity broke at case %d: %v", i, sigs)
		}
	}
	// The corpus must actually reach the interesting outcomes, or the
	// parity above proves little.
	for _, want := range []string{"recovered/explicitly_confirmed", "no_longer_observed/inferred", "active/not_observed"} {
		if outcomes[want] == 0 {
			t.Errorf("the corpus never produced %s; outcomes=%v", want, outcomes)
		}
	}
	if len(outcomes) < 6 {
		t.Errorf("only %d distinct outcomes: %v", len(outcomes), outcomes)
	}
}
