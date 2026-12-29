// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

// lab_pilot_test.go — defects seen in real reports of the lab pilot of 2026-12-26: the decision
// denied a confirmed fault, a recurrence was labelled "No recovery recorded", and a closed case
// offered a ticket that the ticket job never opens.

// The ticket decision says what happens next. It never rewrites how well the fault is proven.
func TestDecisionKeepsTheProvenFault(t *testing.T) {
	pol := ticketing.DefaultIncidentPolicy("t_a")
	for _, analysis := range []string{"confirmed", "probable", "suspected", "undetermined"} {
		for incident, recovery := range map[string]string{"active": "not_observed", "recovering": "explicitly_confirmed",
			"recovered": "explicitly_confirmed", "no_longer_observed": "inferred"} {
			for _, policy := range []string{"open", "hold"} {
				d := buildDecision(analysis, incident, recovery, "not_measured", MonitoringActive, "now", pol, true, 30*time.Minute, true, "")
				d.reconcileTicket(policy, "test reason")
				name := analysis + "/" + incident + "/" + policy
				low := strings.ToLower(d.Reason)
				if analysis == "confirmed" {
					for _, bad := range []string{"not independently confirmed", "no second independent source", "evidence is not enough"} {
						if strings.Contains(low, bad) {
							t.Errorf("%s: a confirmed fault is called unproven: %q", name, d.Reason)
						}
					}
				} else if strings.Contains(low, "fault is confirmed") {
					t.Errorf("%s: an unconfirmed fault is called confirmed: %q", name, d.Reason)
				}
				if recovery == "explicitly_confirmed" {
					if d.Decision != "Monitor" || !strings.Contains(low, "recovered") {
						t.Errorf("%s: every part recovered, and the decision is %q: %q", name, d.Decision, d.Reason)
					}
				} else if strings.Contains(low, "has recovered") {
					t.Errorf("%s: a recovery nobody recorded: %q", name, d.Reason)
				}
			}
		}
	}
}

func TestRecurrenceIsNotNoRecovery(t *testing.T) {
	loss := func(at string) map[string]any { return checkRow("probe_loss", at, nil) }
	const link = "link_state_change"
	for name, c := range map[string]struct {
		sigs  []map[string]any
		later []map[string]any
		state string
	}{
		"check never recovered":            {[]map[string]any{loss("18:12:00")}, nil, "open"},
		"check recovered":                  {[]map[string]any{loss("18:12:00")}, []map[string]any{passed("18:16:00", nil)}, "recovered"},
		"check failed again":               {[]map[string]any{loss("18:12:00"), passed("18:16:00", nil), loss("18:20:00")}, nil, "failed_again"},
		"check failed again, then healthy": {[]map[string]any{loss("18:12:00"), passed("18:16:00", nil), loss("18:20:00")}, []map[string]any{passed("18:26:00", map[string]any{"healthy_since": "2026-07-12T18:24:00+00:00"})}, "recovered"},
		"check failed again, then silent": {[]map[string]any{loss("18:12:00"), passed("18:16:00", nil), loss("18:20:00")},
			[]map[string]any{checkRow(checkMonitoringStatus, "18:26:00", map[string]any{"state": "unavailable", "last_result": "2026-07-12T18:20:00+00:00"})}, "unknown"},
		"link never recovered": {[]map[string]any{recDown(link, recA, "18:12:00")}, nil, "open"},
		"link failed again":    {[]map[string]any{recDown(link, recA, "18:12:00"), recClear(link, recA, "18:15:00"), recDown(link, recA, "18:20:00")}, nil, "failed_again"},
	} {
		t.Run(name, func(t *testing.T) {
			_, b := recoveryOf(c.sigs, c.later...)
			if b.Incident.State != c.state {
				t.Errorf("state %q, want %q (%s)", b.Incident.State, c.state, b.Now.Text)
			}
			if c.state != "failed_again" {
				return
			}
			if badge := rcaCaseState(Report{Brief: b}); badge != "Failed again" {
				t.Errorf("badge %q", badge)
			}
			if strings.Contains(allText(t, b), "no recovery recorded") {
				t.Errorf("the recovery in between is denied: %s", allText(t, b))
			}
			if !strings.HasPrefix(b.Now.Text, "Failed again after a recovery at 12 Jul 18:1") {
				t.Errorf("the state line hides the earlier recovery: %q", b.Now.Text)
			}
			if last := b.Executive[len(b.Executive)-1].Text; !strings.HasPrefix(last, "It recovered and then failed again.") {
				t.Errorf("the manager's summary says %q", last)
			}
		})
	}
}

// The ticket job never opens a ticket for a closed case, so its report does not offer one.
func TestClosedCaseOffersNoTicket(t *testing.T) {
	for _, state := range []string{"open", "closed"} {
		hyp := testHyp("sig.x", 0.9, "WAN circuit flap", []string{"a"}, nil, nil, "network_ops", false)
		meta := testMeta(state, "suspected", "sig.x", hyp)
		meta["affected"] = `{"devices":["r1"]}`
		sig := recDown("link_state_change", recA, "18:12:00")
		sig["severity"] = "crit"
		pol := ticketing.DefaultIncidentPolicy("t_a")
		pol.SuspectedRequiresCritical = false
		rep := BuildReport(ReportInput{ID: "corr-0000-1111-2222", Meta: meta, Signals: []map[string]any{sig}, Now: rcaTestNow,
			Policy: pol, PolicyConfigured: true})
		if rep.Decision.TicketRecommended != "open" {
			t.Fatalf("setup: the policy holds this case: %s", rep.Decision.TicketRecommendReason)
		}
		closed := state == "closed"
		text := rep.Brief.Ticket.Text
		if got := strings.Contains(text, "case is closed"); got != closed {
			t.Errorf("%s case: ticket line %q", state, text)
		}
		if closed && (strings.HasPrefix(text, "Eligible") || strings.Contains(rep.Decision.TicketExecutionNote, "pending")) {
			t.Errorf("a closed case offers a ticket: %q / %q", text, rep.Decision.TicketExecutionNote)
		}
	}
}

// One BGP event, a CPU reading that returned to normal and an administrator's login.
// The CPU and the login are no part of the session, so nothing of the fault recovered.
func TestAContextReadingIsNoPartialRecovery(t *testing.T) {
	bgp := testSig("bgp_adjacency_change", "control_plane", "r1", "device", "r1:192.0.2.5", "high", "2026-07-12 18:12:00", true,
		map[string]any{"signal_id": "bgp", "attrs": `{"peer":"192.0.2.5"}`})
	cpu := testSig("device_resource_anomaly", "device_telemetry", "r1", "device", "r1", "warn", "2026-07-12 18:12:30", true,
		map[string]any{"signal_id": "cpu", "phase": "onset"})
	cpuBack := testSig("device_resource_anomaly_clear", "device_telemetry", "r1", "device", "r1", "info", "2026-07-12 18:16:00", false,
		map[string]any{"signal_id": "cpu-back", "clear_ts": "2026-07-12 18:16:00"})
	login := testSig("login_activity", "control_plane", "r1", "device", "r1", "info", "2026-07-12 18:13:00", true, map[string]any{"signal_id": "login"})
	in := ReportInput{ID: "corr-0000-1111-2222", Meta: testMeta("closed", "suspected", "undetermined", nil), Now: rcaTestNow,
		Signals: []map[string]any{bgp, cpu, cpuBack, login},
		Edges:   []map[string]any{{"from_node": "device:r1:192.0.2.5:bgp_adjacency_change", "to_node": "device:r1:device_resource_anomaly", "grounding_ref": "topology:x"}}}
	rep := BuildReport(in)
	// The event does not say which state the session changed to, so "no recovery" would assume a failure.
	if badge := rcaCaseState(rep); badge != "Current state unknown" {
		t.Errorf("badge %q (%s)", badge, rep.Brief.Now.Text)
	}
	for _, f := range rcaFaults(in.Signals[:3]) {
		if f.kind == "login_activity" {
			t.Error("a login counts as a fault")
		}
	}
	if strings.Contains(rep.States.RecoveryBasis, "of 3") {
		t.Errorf("a login counts as a failed component: %s", rep.States.RecoveryBasis)
	}
}

// The tunnel came back, so a configuration change, which records no recovery, took the
// headline. What broke leads the case, recovered or not.
func TestWhatBrokeLeadsOverAChange(t *testing.T) {
	down := testSig("link_state_change", "control_plane", "r1", "interface", "r1:Tunnel1", "high", "2026-07-12 18:12:00", true,
		map[string]any{"signal_id": "down", "attrs": `{"interface":"Tunnel1","state":"down"}`})
	up := testSig("link_state_change_clear", "control_plane", "r1", "interface", "r1:Tunnel1", "info", "2026-07-12 18:13:00", false,
		map[string]any{"signal_id": "up", "attrs": `{"interface":"Tunnel1","state":"up"}`, "clear_ts": "2026-07-12 18:13:00"})
	change := testSig("device_config_change", "control_plane", "r1", "device", "r1", "info", "2026-07-12 18:12:20", true, map[string]any{"signal_id": "cfg"})
	in := ReportInput{ID: "corr-0000-1111-2222", Meta: testMeta("closed", "suspected", "undetermined", nil), Now: rcaTestNow,
		Signals: []map[string]any{down, up, change},
		Edges:   []map[string]any{{"from_node": "interface:r1:Tunnel1:link_state_change", "to_node": "device:r1:device_config_change", "grounding_ref": "topology:x"}}}
	if h := BuildReport(in).Brief.Headline.Text; !strings.Contains(h, "Tunnel1") {
		t.Errorf("headline %q", h)
	}
	rekey := testSig("ipsec_rekey", "control_plane", "r1", "device", "r1", "info", "2026-07-12 18:12:00", true, map[string]any{"signal_id": "rk"})
	rekeyed := testSig("ipsec_rekey_clear", "control_plane", "r1", "device", "r1", "info", "2026-07-12 18:13:00", false,
		map[string]any{"signal_id": "rk2", "clear_ts": "2026-07-12 18:13:00"})
	in.Signals = []map[string]any{rekey, rekeyed, change}
	if h := BuildReport(in).Brief.Headline.Text; !strings.Contains(h, "onfiguration changed") {
		t.Errorf("a normal rekey broke nothing: %q", h)
	}
	in.Signals = []map[string]any{change}
	if h := BuildReport(in).Brief.Headline.Text; !strings.Contains(h, "onfiguration changed") {
		t.Errorf("alone, the change still leads its own case: %q", h)
	}
}

// A failover that comes with interface counters stays the headline: it is the event that says
// what happened.
func TestAFailoverKeepsTheHeadline(t *testing.T) {
	role := testSig("fhrp_state_change", "control_plane", "r1", "device", "r1", "high", "2026-07-12 18:12:00", true, map[string]any{"signal_id": "role"})
	counters := testSig("if_metric_anomaly", "device_telemetry", "r1", "interface", "r1:Gi0/1", "warn", "2026-07-12 18:12:00", true, map[string]any{"signal_id": "cnt"})
	in := ReportInput{ID: "corr-0000-1111-2222", Meta: testMeta("closed", "suspected", "undetermined", nil), Now: rcaTestNow, Signals: []map[string]any{counters, role},
		Edges: []map[string]any{{"from_node": "device:r1:fhrp_state_change", "to_node": "interface:r1:Gi0/1:if_metric_anomaly", "grounding_ref": "topology:x"}}}
	if h := BuildReport(in).Brief.Headline.Text; !strings.Contains(h, "gateway role") {
		t.Errorf("headline %q", h)
	}
}
