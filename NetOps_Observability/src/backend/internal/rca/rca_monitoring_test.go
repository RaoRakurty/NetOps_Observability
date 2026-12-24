// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_monitoring_test.go — RCA v3 R2b: the monitoring window is "completed, no
// recurrence" only when the devices answered throughout and no recovered fault
// came back; everything else is said as "recurred" or "not verified".

import (
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

const monLink = "link_state_change"

var (
	monT     = time.Date(2026, 7, 12, 18, 15, 0, 0, time.UTC)
	monUntil = monT.Add(30 * time.Minute)
)

func monMeta() map[string]any {
	m := testMeta("closed", "suspected", "undetermined", nil)
	m["tenant_id"] = "acme"
	return m
}

func monLinkSigs() []map[string]any {
	return []map[string]any{recDown(monLink, recA, "18:12:00"), recClear(monLink, recA, "18:15:00")}
}

// monUp is a coverage read with the device up at every step of the window.
func monUp(dev string) map[string][]CoveragePoint {
	var pts []CoveragePoint
	for t := monT; !t.After(monUntil); t = t.Add(time.Minute) {
		pts = append(pts, CoveragePoint{At: t, Up: true})
	}
	return map[string][]CoveragePoint{dev: pts}
}

func monEvidence(cov map[string][]CoveragePoint) *MonitoringEvidence {
	return &MonitoringEvidence{Start: monT, Until: monUntil, Step: time.Minute, Devices: []string{"r1"}, Coverage: cov}
}

func monRow(kind, entity, at string) map[string]any {
	return map[string]any{"kind": kind, "modality_class": "control_plane", "entity_type": "interface", "entity_id": entity,
		"severity": "high", "seen_at": "2026-07-12 " + at}
}

func monReport(t *testing.T, sigs []map[string]any, ev *MonitoringEvidence, now time.Time) Report {
	t.Helper()
	return BuildReport(ReportInput{
		ID: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", Meta: monMeta(), Signals: sigs,
		Policy: ticketing.DefaultIncidentPolicy("t1"), Now: now, Monitoring: ev,
	})
}

func TestMonitoringJudgedFromEvidence(t *testing.T) {
	cut := func(from, to string) map[string][]CoveragePoint {
		var pts []CoveragePoint
		for _, p := range monUp("r1")["r1"] {
			hm := p.At.Format("15:04")
			if hm < from || hm > to {
				pts = append(pts, p)
			}
		}
		return map[string][]CoveragePoint{"r1": pts}
	}
	down := monUp("r1")
	down["r1"][15].Up = false // 18:30
	cases := []struct {
		name  string
		ev    func() *MonitoringEvidence
		state string
		basis string
	}{
		{"covered and nothing came back", func() *MonitoringEvidence { return monEvidence(monUp("r1")) },
			MonitoringCompleted, "No recurrence through 2026-07-12 18:45:00 UTC; r1 answered its collectors throughout"},
		{"the device stopped answering", func() *MonitoringEvidence { return monEvidence(down) },
			MonitoringNotVerified, "r1 stopped answering its collectors at 2026-07-12 18:30:00 UTC"},
		{"telemetry stopped at 18:20", func() *MonitoringEvidence { return monEvidence(cut("18:21", "18:45")) },
			MonitoringNotVerified, "no telemetry from r1 after 2026-07-12 18:20:00 UTC"},
		{"a gap in the middle", func() *MonitoringEvidence { return monEvidence(cut("18:21", "18:29")) },
			MonitoringNotVerified, "no telemetry from r1 between 2026-07-12 18:21:00 UTC and 2026-07-12 18:30:00 UTC"},
		{"no series at all", func() *MonitoringEvidence { return monEvidence(nil) },
			MonitoringNotVerified, "no telemetry from r1 during the window"},
		{"a series with no points", func() *MonitoringEvidence {
			return monEvidence(map[string][]CoveragePoint{"r1": {}})
		}, MonitoringNotVerified, "no telemetry from r1 during the window"},
		{"telemetry store unreadable", func() *MonitoringEvidence {
			ev := monEvidence(nil)
			ev.CoverageUnread = true
			return ev
		}, MonitoringNotVerified, "device telemetry could not be read"},
		{"the device is not one of the owner's", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Unresolved = []string{"r1"}
			return ev
		}, MonitoringNotVerified, "r1 is not one known device of this organization"},
		{"the fault came back", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Recurrences = []map[string]any{monRow(monLink, recA, "18:20:00")}
			return ev
		}, MonitoringRecurred, "Link up/down on r1:Gi1 recurred at 2026-07-12 18:20:00 UTC, 5m 00s after it recovered"},
		{"recurrence beats a coverage gap", func() *MonitoringEvidence {
			ev := monEvidence(nil)
			ev.Recurrences = []map[string]any{monRow(monLink, recA, "18:20:00")}
			return ev
		}, MonitoringRecurred, "recurred"},
		{"another port's fault is not a recurrence", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Recurrences = []map[string]any{monRow(monLink, recB, "18:20:00")}
			return ev
		}, MonitoringCompleted, "No recurrence"},
		{"another kind on the same port is not this fault", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Recurrences = []map[string]any{monRow("if_errors_high", recA, "18:20:00")}
			return ev
		}, MonitoringCompleted, "No recurrence"},
		{"a clear is not a recurrence", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Recurrences = []map[string]any{monRow(monLink+"_clear", recA, "18:20:00")}
			return ev
		}, MonitoringCompleted, "No recurrence"},
		{"after the window is not inside it", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Recurrences = []map[string]any{monRow(monLink, recA, "18:50:00")}
			return ev
		}, MonitoringCompleted, "No recurrence"},
		{"at the recovery time the order is unknown", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Recurrences = []map[string]any{monRow(monLink, recA, "18:15:00")}
			return ev
		}, MonitoringNotVerified, "their order is not established"},
		{"recurrence read failed", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.RecurrenceUnread = true
			return ev
		}, MonitoringNotVerified, "recurrence could not be checked"},
		{"evidence for another window", func() *MonitoringEvidence {
			ev := monEvidence(monUp("r1"))
			ev.Start = monT.Add(time.Minute)
			return ev
		}, MonitoringNotVerified, "the check read a different window"},
		{"nothing read", func() *MonitoringEvidence { return nil },
			MonitoringNotVerified, monitoringNotCheckedBy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := monReport(t, monLinkSigs(), c.ev(), rcaTestNow)
			if rep.States.Incident != "recovered" || rep.Times.RecoveredAt != FmtUTC(monT) {
				t.Fatalf("setup: %s recovered at %q", rep.States.Incident, rep.Times.RecoveredAt)
			}
			if rep.States.Monitoring != c.state || !strings.Contains(rep.States.MonitoringBasis, c.basis) {
				t.Fatalf("monitoring = %s (%s), want %s containing %q", rep.States.Monitoring, rep.States.MonitoringBasis, c.state, c.basis)
			}
			if rep.Decision.AutoCloseEligible != (c.state == MonitoringCompleted) {
				t.Errorf("auto-close eligible = %v with monitoring %s", rep.Decision.AutoCloseEligible, c.state)
			}
			validated := false
			for _, m := range rep.Semantics.Milestones {
				validated = validated || m.Key == msRecoveryValidation
			}
			if validated != (c.state == MonitoringCompleted) {
				t.Errorf("recovery-validation milestone = %v with monitoring %s", validated, c.state)
			}
			if c.state == MonitoringRecurred && !strings.Contains(rep.Decision.Reason, "returned during the monitoring period") {
				t.Errorf("decision reason = %q", rep.Decision.Reason)
			}
		})
	}
}

func TestMonitoringWaitsForTheWindowAndLateEvidence(t *testing.T) {
	for _, now := range []time.Time{monUntil.Add(-time.Minute), monUntil.Add(4 * time.Minute)} {
		rep := monReport(t, monLinkSigs(), nil, now)
		if rep.States.Monitoring != MonitoringActive {
			t.Fatalf("at %s monitoring = %s, want active", now, rep.States.Monitoring)
		}
		if _, ok := PlanMonitoring(monMeta(), monLinkSigs(), nil, 30*time.Minute, now); ok {
			t.Fatalf("at %s nothing is due to be read", now)
		}
	}
	if _, ok := PlanMonitoring(monMeta(), monLinkSigs(), nil, 30*time.Minute, monUntil.Add(monitoringSettle)); !ok {
		t.Fatal("at until + settle the check is due")
	}
}

// The plan's recovery time is the report's own, for every shape of recovery.
func TestMonitoringPlanMatchesTheReport(t *testing.T) {
	fixtures := map[string][]map[string]any{
		"one port": monLinkSigs(),
		"two ports": {recDown(monLink, recA, "18:12:00"), recDown(monLink, recB, "18:12:30"),
			recClear(monLink, recA, "18:14:00"), recClear(monLink, recB, "18:16:00")},
		"probe": {testSig("probe_loss", "active_probe", "prober", "path", "p->x", "high", "2026-07-12 18:12:00", true, nil),
			testSig("probe_loss_clear", "active_probe", "prober", "path", "p->x", "info", "2026-07-12 18:20:00", true, nil)},
		"status up": {recDown(monLink, recA, "18:12:00"),
			testSig("interface_status", "control_plane", "r1", "interface", recA, "info", "2026-07-12 18:17:00", true,
				map[string]any{"attrs": `{"state":"up"}`})},
	}
	for name, sigs := range fixtures {
		rep := monReport(t, sigs, nil, rcaTestNow)
		p, ok := PlanMonitoring(monMeta(), sigs, nil, MonitoringWindow(ticketing.DefaultIncidentPolicy("t1")), rcaTestNow)
		if rep.Times.RecoveredAt == "" {
			if ok {
				t.Errorf("%s: a plan for a case that did not recover", name)
			}
			continue
		}
		if !ok || FmtUTC(p.Start) != rep.Times.RecoveredAt || FmtUTC(p.Until) != rep.Times.MonitoringUntil {
			t.Errorf("%s: plan %s–%s, report %s–%s", name, FmtUTC(p.Start), FmtUTC(p.Until), rep.Times.RecoveredAt, rep.Times.MonitoringUntil)
		}
	}
}

func TestMonitoringPlanDevicesAndUnmapped(t *testing.T) {
	sigs := append(monLinkSigs(),
		testSig("bgp_adjacency_change", "control_plane", "r2", "device", "r2", "high", "2026-07-12 18:12:10", true, nil),
		testSig("bgp_adjacency_change_clear", "control_plane", "r2", "device", "r2", "info", "2026-07-12 18:14:00", true, nil),
		testSig("probe_loss", "active_probe", "prober", "path", "p->x", "high", "2026-07-12 18:12:00", true, nil),
		testSig("probe_loss_clear", "active_probe", "prober", "path", "p->x", "info", "2026-07-12 18:13:00", true, nil),
	)
	p, ok := PlanMonitoring(monMeta(), sigs, nil, 30*time.Minute, rcaTestNow)
	if !ok {
		t.Fatal("expected a plan")
	}
	if strings.Join(p.Devices, ",") != "r1,r2" || strings.Join(p.Unmapped, ",") != "p->x" {
		t.Fatalf("devices %v unmapped %v", p.Devices, p.Unmapped)
	}
	// A probe path has no device telemetry: never "completed" on its behalf.
	ev := &MonitoringEvidence{Start: p.Start, Until: p.Until, Step: time.Minute, Devices: p.Devices, Unmapped: p.Unmapped,
		Coverage: map[string][]CoveragePoint{}}
	for _, d := range p.Devices {
		for t0 := p.Start; !t0.After(p.Until); t0 = t0.Add(time.Minute) {
			ev.Coverage[d] = append(ev.Coverage[d], CoveragePoint{At: t0, Up: true})
		}
	}
	rep := monReport(t, sigs, ev, rcaTestNow)
	if rep.States.Monitoring != MonitoringNotVerified || !strings.Contains(rep.States.MonitoringBasis, "no device telemetry covers p->x") {
		t.Fatalf("monitoring = %s (%s)", rep.States.Monitoring, rep.States.MonitoringBasis)
	}
}

func TestMonitoringRecurrenceQueryIsBoundedAndOwnerScoped(t *testing.T) {
	m := monMeta()
	m["tenant_id"] = `acme' OR '1'='1`
	p, ok := PlanMonitoring(m, monLinkSigs(), nil, 30*time.Minute, rcaTestNow)
	if !ok {
		t.Fatal("expected a plan")
	}
	q, ok := p.RecurrenceQuery()
	if !ok {
		t.Fatal("expected a query")
	}
	for _, must := range []string{
		`WHERE tenant_id = 'acme\' OR \'1\'=\'1'`,
		"s.ts > toDateTime64('2026-07-12 18:15:00.000', 3, 'UTC')",
		"s.ts <= toDateTime64('2026-07-12 18:45:00.000', 3, 'UTC')",
		"ingest_ts <= toDateTime64('2026-07-12 20:00:00.000', 3, 'UTC')",
		"entity_id IN ('r1:Gi1')", "NOT endsWith(kind, '_clear')", "LIMIT 500",
	} {
		if !strings.Contains(q, must) {
			t.Errorf("query missing %q:\n%s", must, q)
		}
	}
}

// The monitoring read feeds only the monitoring check: the faults priority
// reads are the same with or without it.
func TestMonitoringNeverChangesTheFaults(t *testing.T) {
	before := FaultStates(monLinkSigs(), nil)
	_ = monReport(t, monLinkSigs(), &MonitoringEvidence{Start: monT, Until: monUntil,
		Recurrences: []map[string]any{monRow(monLink, recA, "18:20:00")}}, rcaTestNow)
	after := FaultStates(monLinkSigs(), nil)
	if len(before) != 1 || len(after) != 1 || !before[0].Recovered || !after[0].Recovered {
		t.Fatalf("faults changed: %+v → %+v", before, after)
	}
}
