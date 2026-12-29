// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_recovery_fault_test.go — RCA v3 R1: every fault needs its OWN recovery. Before
// this, the latest recovery on any of the incident's entities recovered all of them,
// so one port coming back closed an incident whose other port was still down.

import (
	"strings"
	"testing"
	"time"
)

const (
	recA = "r1:Gi1"
	recB = "r1:Gi2"
)

func recDown(kind, entity, at string) map[string]any {
	extra := map[string]any{"signal_id": "d-" + kind + entity + at}
	if kind == "link_state_change" {
		extra["attrs"] = `{"state":"down"}` // as syslog and traps record it
	}
	return testSig(kind, "control_plane", "r1", "interface", entity, "high", "2026-07-12 "+at, true, extra)
}

func recClear(kind, entity, at string) map[string]any {
	return testSig(kind+"_clear", "control_plane", "r1", "interface", entity, "info", "2026-07-12 "+at, false,
		map[string]any{"clear_ts": "2026-07-12 " + at, "signal_id": "c-" + kind + entity + at})
}

func recEpisode(kind, entity, at string) map[string]any {
	s := recDown(kind, entity, at)
	s["phase"] = "onset"
	return s
}

func TestEveryFaultNeedsItsOwnRecovery(t *testing.T) {
	const link = "link_state_change"
	cases := []struct {
		name      string
		sigs      []map[string]any
		recovered bool
		state     string
		basis     string // must appear in the basis
	}{
		{"both ports came back", []map[string]any{
			recDown(link, recA, "18:00:00"), recDown(link, recB, "18:00:01"),
			recClear(link, recA, "18:05:00"), recClear(link, recB, "18:06:00"),
		}, true, "explicitly_confirmed", ""},
		{"one port came back", []map[string]any{
			recDown(link, recA, "18:00:00"), recDown(link, recB, "18:00:01"),
			recClear(link, recA, "18:05:00"),
		}, false, "partial", "1 of 2 component faults recovered. No recovery was seen for r1:Gi2."},
		{"the port came back and failed again", []map[string]any{
			recDown(link, recA, "18:00:00"), recClear(link, recA, "18:05:00"), recDown(link, recA, "18:06:00"),
		}, false, "failed_validation", "continued through 2026-07-12 18:06:00"},
		{"the clear is an earlier episode's", []map[string]any{
			recClear(link, recA, "17:59:00"), recDown(link, recA, "18:00:00"),
		}, false, "inferred", ""},
		{"down and up carry the same time", []map[string]any{
			recDown(link, recA, "18:00:00"), recClear(link, recA, "18:00:00"),
		}, false, "inferred", "order is not known"},
		{"the error counter cleared on a port that is down", []map[string]any{
			recDown(link, recA, "18:00:00"), recEpisode("if_errors", recA, "18:00:05"), recClear("if_errors", recA, "18:04:00"),
		}, false, "partial", "1 of 2 component faults recovered"},
		{"the link is up but its errors are still open", []map[string]any{
			recDown(link, recA, "18:00:00"), recEpisode("if_errors", recA, "18:00:05"), recClear(link, recA, "18:04:00"),
		}, false, "partial", "1 of 2 component faults recovered"},
		{"trap and poll see one link state", []map[string]any{
			recDown(link, recA, "18:00:00"), recEpisode("if_state_anomaly", recA, "18:00:30"), recClear(link, recA, "18:04:00"),
		}, true, "explicitly_confirmed", ""},
		{"a change on the box is not waiting to recover", []map[string]any{
			recDown(link, recA, "18:00:00"), recDown("device_config_change", "r1", "17:59:50"), recClear(link, recA, "18:04:00"),
		}, true, "explicitly_confirmed", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			rep := buildTestReport(t, testMeta("closed", "suspected", "undetermined", nil), c.sigs)
			if got := rep.States.Incident == "recovered"; got != c.recovered {
				t.Fatalf("recovered = %v, want %v (recovery %s: %s)", got, c.recovered, rep.States.Recovery, rep.States.RecoveryBasis)
			}
			if rep.States.Recovery != c.state || !strings.Contains(rep.States.RecoveryBasis, c.basis) {
				t.Fatalf("recovery = %s %q, want %s with %q", rep.States.Recovery, rep.States.RecoveryBasis, c.state, c.basis)
			}
			if !c.recovered && (rep.Times.RecoveredAt != "" || rep.Times.MonitoringUntil != "") {
				t.Fatalf("not recovered, yet recovered_at=%q monitoring_until=%q", rep.Times.RecoveredAt, rep.Times.MonitoringUntil)
			}
			if c.state == "partial" {
				if s := rep.Summary.Management; !strings.Contains(s, "no recovery recorded") && !strings.Contains(s, "has not recovered since") {
					t.Errorf("summary must state the partial recovery: %q", rep.Summary.Management)
				}
			}
		})
	}
}

// One of two paths passing again is not the service restored.
func TestPartialServiceRecoveryIsNotServiceRestored(t *testing.T) {
	path := func(kind, to, at string, attached bool) map[string]any {
		return testSig(kind, "active_probe", "p", "path", "p->"+to, "high", "2026-07-12 "+at, attached,
			map[string]any{"signal_id": kind + to + at})
	}
	rep := buildTestReport(t, testMeta("closed", "suspected", "undetermined", nil), []map[string]any{
		path("probe_loss", "a", "18:00:00", true), path("probe_loss", "b", "18:00:00", true),
		path("probe_loss_clear", "a", "18:05:00", false),
	})
	if rep.States.Incident == "recovered" || rep.States.RecoveryService.State != "partial" || rep.States.Recovery != "partial" {
		t.Fatalf("incident=%s service=%+v", rep.States.Incident, rep.States.RecoveryService)
	}
}

func TestFaultLabelsAreBounded(t *testing.T) {
	var faults []*rcaFault
	for _, n := range []string{"a", "b", "c", "d", "e", "a", ""} {
		faults = append(faults, &rcaFault{label: n})
	}
	if got := rcaFaultLabels(faults); got != "a, b, c and 3 more" {
		t.Fatalf("labels = %q", got)
	}
}

// ---- recoveries after the case window ------------------------------------------

func laterMeta() map[string]any {
	m := testMeta("closed", "suspected", "undetermined", nil)
	m["tenant_id"] = "acme"
	m["window_start"], m["window_end"] = "2026-07-12 18:00:00", "2026-07-12 18:10:00"
	return m
}

func TestLaterRecoveryQueryIsBoundedAndTenantScoped(t *testing.T) {
	down := recDown("link_state_change", "r1:Gi1' OR 1=1 --", "18:00:00")
	loose := recDown("link_state_change", "r9:Gi9", "18:00:00")
	loose["attached"] = false
	now := time.Date(2026, 7, 12, 19, 0, 0, 0, time.UTC)
	sql, ok := LaterRecoveryQuery(laterMeta(), []map[string]any{down, loose}, now)
	if !ok {
		t.Fatal("a faulted entity must be looked up")
	}
	for _, must := range []string{
		"tenant_id = 'acme'", `entity_id IN ('r1:Gi1\' OR 1=1 --')`,
		"s.ts > toDateTime64('2026-07-12 18:10:00.000'", "s.ts <= toDateTime64('2026-07-12 19:00:00.000'",
		"ingest_ts <= toDateTime64('2026-07-12 19:00:00.000'", "LIMIT 1000",
	} {
		if !strings.Contains(sql, must) {
			t.Errorf("query lacks %q:\n%s", must, sql)
		}
	}
	if strings.Contains(sql, "r9:Gi9") {
		t.Error("an entity the case does not hold was looked up")
	}
	late, _ := LaterRecoveryQuery(laterMeta(), []map[string]any{down}, now.AddDate(0, 1, 0))
	if !strings.Contains(late, "s.ts <= toDateTime64('2026-07-13 18:10:00.000'") {
		t.Errorf("the search must stop a day after the window:\n%s", late)
	}
	if _, ok := LaterRecoveryQuery(laterMeta(), nil, now); ok {
		t.Error("a case with no fault has nothing to look for")
	}
	if _, ok := LaterRecoveryQuery(laterMeta(), []map[string]any{down}, time.Date(2026, 7, 12, 18, 10, 0, 0, time.UTC)); ok {
		t.Error("nothing is after a window that ends now")
	}
}

func laterRow(kind, entity, at, attrs string) map[string]any {
	return map[string]any{"kind": kind, "modality_class": "control_plane", "entity_type": "interface", "entity_id": entity,
		"severity": "info", "metric_name": "", "attrs": attrs, "seen_at": "2026-07-12 " + at}
}

func TestRecoveryAfterTheWindowIsReported(t *testing.T) {
	build := func(rows []map[string]any, unread bool) Report {
		return BuildReport(ReportInput{ID: "aaaaaaaa-0000-0000-0000-000000000001", Meta: laterMeta(),
			Signals:         []map[string]any{recDown("link_state_change", recA, "18:00:00"), recDown("link_state_change", recA, "18:10:00")},
			LaterRecoveries: LaterRecoveries(rows), LaterRecoveriesUnread: unread,
			Now: time.Date(2026, 7, 12, 23, 0, 0, 0, time.UTC)})
	}
	rep := build([]map[string]any{
		laterRow("link_state_change_clear", recA, "18:20:00", "{}"),
		laterRow("link_state_change_clear", recA, "20:20:00", "{}"), // a later episode's
	}, false)
	if rep.States.Incident != "recovered" || rep.Times.RecoveredAt != "2026-07-12 18:20:00 UTC" {
		t.Fatalf("incident=%s recovered_at=%q, want the first recovery after the fault", rep.States.Incident, rep.Times.RecoveredAt)
	}
	// Rows are input: another port, a fault kind, a state that is not up, no time.
	for name, row := range map[string]map[string]any{
		"another port": laterRow("link_state_change_clear", recB, "18:20:00", "{}"),
		"a fault":      laterRow("link_state_change", recA, "18:20:00", "{}"),
		"still down":   laterRow("interface_status", recA, "18:20:00", `{"state":"down"}`),
		"no time":      {"kind": "link_state_change_clear", "entity_type": "interface", "entity_id": recA},
	} {
		if rep := build([]map[string]any{row}, false); rep.States.Incident == "recovered" {
			t.Errorf("%s recovered the incident", name)
		}
	}
	rep = build(nil, true)
	if rep.States.Incident == "recovered" || !strings.Contains(rep.States.RecoveryBasis, "could not be read") ||
		strings.Contains(rep.States.RecoveryBasis, "no explicit recovery evidence was captured") {
		t.Fatalf("a failed read must be said, not read as silence: %q", rep.States.RecoveryBasis)
	}
}

// Errors in and errors out of one port are two counters with two lives.
func TestEachCounterSeriesNeedsItsOwnClear(t *testing.T) {
	ep := func(sig map[string]any, metric string) map[string]any {
		sig["metric_name"] = metric
		return sig
	}
	sigs := []map[string]any{
		ep(recEpisode("if_errors", recA, "18:00:00"), "ifInErrors"), ep(recEpisode("if_errors", recA, "18:00:10"), "ifOutErrors"),
		ep(recClear("if_errors", recA, "18:05:00"), "ifInErrors"),
	}
	rep := buildTestReport(t, testMeta("closed", "suspected", "undetermined", nil), sigs)
	if rep.States.Recovery != "partial" {
		t.Fatalf("recovery = %s (%s), want partial", rep.States.Recovery, rep.States.RecoveryBasis)
	}
}
