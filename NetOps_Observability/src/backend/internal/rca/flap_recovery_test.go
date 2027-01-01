// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"strings"
	"testing"
)

// flap_recovery_test.go: a flap is counted from the losses of one session, so it ends when that
// session comes back (lab, 2026-12-30: "no recovery recorded" stood beside a recorded recovery).

const flapTunnel = "10.0.0.1/mpls|10.0.0.2/mpls"

func tunnelRow(kind, observer, id, ts string, attached bool, attrs string) map[string]any {
	return testSig(kind, "control_plane", observer, "path", id, "warn", ts, attached, map[string]any{
		"signal_id": kind + observer + id + ts, "attrs": `{"tunnel_id":"` + id + `"` + attrs + `}`})
}

const counted = `,"derived_from":"controller_bfd_down","losses":3,"window_s":600,"first_loss":"2026-07-12T18:06:00+00:00"`

func flapReport(t *testing.T, sigs, later []map[string]any, meta map[string]any) Report {
	t.Helper()
	if meta == nil {
		meta = testMeta("closed", "suspected", "undetermined", nil)
	}
	in := testReportInput(meta, sigs)
	in.LaterRecoveries = LaterRecoveries(asRows(later))
	return BuildReport(in)
}

func TestAFlapEndsWithItsOwnTunnel(t *testing.T) {
	loss := func(by, at string) map[string]any {
		return tunnelRow("controller_bfd_down", by, flapTunnel, at, true, `,"state":"raise"`)
	}
	flap := func(by, at string) map[string]any {
		return tunnelRow("tunnel_flap", by, flapTunnel, at, true, counted)
	}
	clear := func(id string) []map[string]any {
		return []map[string]any{tunnelRow("controller_bfd_down_clear", "edge-1", id, "2026-07-12 18:31:00", false, "")}
	}
	both := []map[string]any{loss("edge-1", "2026-07-12 18:14:00"), flap("edge-1", "2026-07-12 18:14:00"), loss("edge-2", "2026-07-12 18:14:06"), flap("edge-2", "2026-07-12 18:14:06")}
	rep := flapReport(t, both, clear(flapTunnel), nil)
	b := rep.Brief
	if b.Headline.Text != "MPLS tunnel flapped 3 times in 8 minutes" {
		t.Errorf("heading: %q", b.Headline.Text)
	}
	if !strings.HasPrefix(b.Finding.Text, "Endpoints: 10.0.0.1 ↔ 10.0.0.2. Reported by edge-1 and edge-2.") {
		t.Errorf("finding: %q", b.Finding.Text)
	}
	if b.Now.Text != "Tunnel up when last reported, at 12 Jul 18:31 UTC. No later loss is recorded." || b.Incident.State != "recovered" {
		t.Errorf("now %q, state %q", b.Now.Text, b.Incident.State)
	}
	for _, l := range b.Evidence {
		if strings.Contains(l.Text, "no recovery recorded") || strings.Contains(l.Text, "/mpls") {
			t.Errorf("evidence: %s", l.Text)
		}
	}
	// The recovery of another tunnel of the same edge says nothing about this one.
	rep = flapReport(t, both, clear("10.0.0.1/mpls|10.0.0.3/mpls"), nil)
	if rep.Brief.Incident.State != "open" || !strings.HasPrefix(rep.Brief.Now.Text, "Tunnel state unknown.") {
		t.Errorf("another tunnel's recovery: %q, %q", rep.Brief.Incident.State, rep.Brief.Now.Text)
	}
	// Only the flap is in the case: it still ends with its tunnel.
	rep = flapReport(t, []map[string]any{flap("edge-1", "2026-07-12 18:14:00")}, clear(flapTunnel), nil)
	if rep.Brief.Incident.State != "recovered" {
		t.Errorf("the flap alone: %q", rep.Brief.Incident.State)
	}
	// A record that names another source than the engine counts from is not believed.
	odd := tunnelRow("tunnel_flap", "edge-1", flapTunnel, "2026-07-12 18:14:00", true, strings.Replace(counted, "controller_bfd_down", "device_alarm", 1))
	if k := rcaFaultKind(odd); k != "tunnel_flap" {
		t.Errorf("a flap derived from %q", k)
	}
}

// The priority rules read the loss of a tunnel, not the count of its losses.
func TestAFlapDoesNotHideTheLossFromThePriority(t *testing.T) {
	flap := tunnelRow("tunnel_flap", "edge-1", flapTunnel, "2026-07-12 18:14:00", true, counted)
	loss := tunnelRow("controller_bfd_down", "edge-1", flapTunnel, "2026-07-12 18:14:00", true, "")
	for name, sigs := range map[string][]map[string]any{"flap first": {flap, loss}, "loss first": {loss, flap}} {
		st := FaultStates(sigs, nil)
		if len(st) != 1 || st[0].Kind != "controller_bfd_down" || len(st[0].Signals) != 2 {
			t.Errorf("%s: %+v", name, st)
		}
	}
	other := tunnelRow("controller_bfd_down", "edge-1", "10.0.0.1/lte|10.0.0.2/lte", "2026-07-12 18:15:00", true, "")
	other["entity_id"], loss["entity_id"], other["entity_type"], loss["entity_type"] = "edge-1", "edge-1", "device", "device"
	if st := FaultStates([]map[string]any{loss, other}, nil); len(st) != 2 || len(st[0].Signals) != 1 || len(st[1].Signals) != 1 {
		t.Errorf("two tunnels of one edge: %+v", st)
	}
}

func TestABGPFlapEndsWithItsSession(t *testing.T) {
	row := func(kind, ts string, attached bool, attrs string) map[string]any {
		return testSig(kind, "control_plane", "r-1", "device", "r-1:192.0.2.9", "warn", ts, attached, map[string]any{"attrs": `{"peer":"192.0.2.9"` + attrs + `}`})
	}
	flap := row("bgp_peer_flap", "2026-07-12 18:14:00", true, strings.Replace(counted, "controller_bfd_down", "bgp_adjacency_change", 1))
	rep := flapReport(t, []map[string]any{flap}, []map[string]any{row("bgp_adjacency_change_clear", "2026-07-12 18:31:00", false, "")}, nil)
	if rep.Brief.Headline.Text != "BGP session to 192.0.2.9 on r-1 flapped 3 times in 8 minutes" || rep.Brief.Now.Text != "Session up when last reported, at 12 Jul 18:31 UTC. No later loss is recorded." {
		t.Errorf("%q\n%q", rep.Brief.Headline.Text, rep.Brief.Now.Text)
	}
}

func TestTheReasonForClosingIsTheEnginesOwn(t *testing.T) {
	flap := []map[string]any{tunnelRow("tunnel_flap", "edge-1", flapTunnel, "2026-07-12 18:14:00", true, counted)}
	for blob, want := range map[string]string{
		`{"closure":{"quiet_s":900.0,"reason":"quiet"},"ranking":{"hypotheses":[]}}`: "Closed at 12 Jul 18:29 UTC: nothing new was reported for 15 minutes. That does not show that the fault ended.",
		`{"closure":{"reason":"limit"},"ranking":{"hypotheses":[]}}`:                 "Closed at 12 Jul 18:29 UTC: the limit of open cases was reached. That does not show that the fault ended.",
		`{"ranking":{"hypotheses":[]}}`:                                              "Closed at 12 Jul 18:29 UTC. The reason for closing was not recorded.",
	} {
		meta := testMeta("closed", "suspected", "undetermined", nil)
		meta["hypotheses"], meta["created_at"] = blob, "2026-07-12 18:29:00"
		if got := flapReport(t, flap, nil, meta).Brief.Case.Text; got != want {
			t.Errorf("%s\n got %q\nwant %q", blob, got, want)
		}
	}
	meta := testMeta("open", "suspected", "undetermined", nil)
	meta["hypotheses"] = `{"closure":{"reason":"quiet","quiet_s":900}}`
	if got := flapReport(t, flap, nil, meta).Brief.Case.Text; got != "" {
		t.Errorf("an open case: %q", got)
	}
}
