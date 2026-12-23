// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// Governance policy 6 W2/W5 (owner 2026-12-20): the report's "Wireless clients
// affected" measure reads the engine's `counts` column, fail closed. Devices ≠
// clients ≠ sessions ≠ users: a count is stated only for identified clients
// with their own failure evidence; absent is "not measured", never 0.

import (
	"strings"
	"testing"
)

func wirelessMeasure(t *testing.T, in rcaImpactInput) rcaImpactMeasure {
	t.Helper()
	for _, m := range buildImpactProvenance(in).Measures {
		if m.Measure == "wireless_clients" {
			return m
		}
	}
	t.Fatal("the wireless_clients measure must always be listed")
	return rcaImpactMeasure{}
}

func TestDecodeCaseCounts(t *testing.T) {
	cases := []struct {
		name string
		raw  any
		want CaseCounts
	}{
		{"missing column", nil, CaseCounts{}},
		{"empty", "", CaseCounts{}},
		{"not measured", "{}", CaseCounts{}},
		{"positive", `{"rev":1,"wireless_clients_confirmed":3}`, CaseCounts{Present: true, Clients: 3}},
		{"both", `{"rev":1,"wireless_clients_confirmed":2,"wireless_sessions_unattributed":5}`,
			CaseCounts{Present: true, Clients: 2, Unattributed: 5}},
		{"sessions only", `{"rev":1,"wireless_sessions_unattributed":4}`, CaseCounts{Present: true, Unattributed: 4}},
		{"another revision", `{"rev":2,"wireless_clients_confirmed":3}`, CaseCounts{Unread: true}},
		{"no revision", `{"wireless_clients_confirmed":3}`, CaseCounts{Unread: true}},
		{"explicit zero", `{"rev":1,"wireless_clients_confirmed":0}`, CaseCounts{Unread: true}},
		{"negative", `{"rev":1,"wireless_clients_confirmed":-2}`, CaseCounts{Unread: true}},
		{"fractional", `{"rev":1,"wireless_clients_confirmed":1.5}`, CaseCounts{Unread: true}},
		{"string count", `{"rev":1,"wireless_clients_confirmed":"3"}`, CaseCounts{Unread: true}},
		{"unknown key", `{"rev":1,"wireless_clients_confirmed":3,"users":3}`, CaseCounts{Unread: true}},
		{"rev only", `{"rev":1}`, CaseCounts{Unread: true}},
		{"malformed", `{"rev":1,`, CaseCounts{Unread: true}},
		{"not a string", map[string]any{"rev": 1}, CaseCounts{}},
	}
	for _, c := range cases {
		meta := map[string]any{}
		if c.raw != nil {
			meta["counts"] = c.raw
		}
		if got := DecodeCaseCounts(meta); got != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestWirelessClientsMeasure(t *testing.T) {
	// Positive: identified clients are a measured count, never users.
	m := wirelessMeasure(t, rcaImpactInput{WirelessClients: CaseCounts{Present: true, Clients: 3, Unattributed: 2}})
	if m.Status != impactMeasured || m.Value == nil || *m.Value != 3 || m.Unit != "clients" {
		t.Fatalf("positive: %+v", m)
	}
	for _, want := range []string{"3 identified wireless clients", "not a user", "2 failed sessions", "randomized MAC"} {
		if !strings.Contains(m.Basis, want) {
			t.Errorf("basis %q lacks %q", m.Basis, want)
		}
	}
	// Sessions only: no client count can be stated.
	m = wirelessMeasure(t, rcaImpactInput{WirelessClients: CaseCounts{Present: true, Unattributed: 4}})
	if m.Status != impactNotMeasured || m.Value != nil || !strings.Contains(m.Basis, "no client count can be stated") {
		t.Fatalf("sessions only: %+v", m)
	}
	// Missing: not measured, and association alone is said not to count.
	m = wirelessMeasure(t, rcaImpactInput{})
	if m.Status != impactNotMeasured || m.Value != nil || !strings.Contains(m.Basis, "not counted as affected") {
		t.Fatalf("missing: %+v", m)
	}
	// Contradictory / unreadable: never partly used.
	m = wirelessMeasure(t, rcaImpactInput{WirelessClients: CaseCounts{Unread: true, Clients: 9}})
	if m.Status != impactNotMeasured || m.Value != nil || !strings.Contains(m.Basis, "cannot read") {
		t.Fatalf("unread: %+v", m)
	}
}

// A wireless client count never becomes a user or session count.
func TestWirelessClientsNeverBecomeUsers(t *testing.T) {
	p := buildImpactProvenance(rcaImpactInput{WirelessClients: CaseCounts{Present: true, Clients: 40}})
	for _, m := range p.Measures {
		switch m.Measure {
		case "active_users", "sessions", "user_minutes":
			if m.Status != impactNotMeasured || m.Value != nil {
				t.Errorf("%s derived from a client count: %+v", m.Measure, m)
			}
		}
	}
}

// The report reads the column from the object row it was built from.
func TestReportReadsTheCountsColumn(t *testing.T) {
	meta := map[string]any{"counts": `{"rev":1,"wireless_clients_confirmed":2}`}
	if got := DecodeCaseCounts(meta); !got.Present || got.Clients != 2 {
		t.Fatalf("got %+v", got)
	}
}
