// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_recovery_fault_test.go — RCA v3 R1: every fault needs its OWN recovery. Before
// this, the latest recovery on any of the incident's entities recovered all of them,
// so one port coming back closed an incident whose other port was still down.

import (
	"strings"
	"testing"
)

const (
	recA = "r1:Gi1"
	recB = "r1:Gi2"
)

func recDown(kind, entity, at string) map[string]any {
	return testSig(kind, "control_plane", "r1", "interface", entity, "high", "2026-07-12 "+at, true,
		map[string]any{"signal_id": "d-" + kind + entity + at})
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
				if !strings.Contains(rep.Summary.Management, c.basis) || strings.Contains(rep.Summary.Management, "no recovery evidence was captured") {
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
