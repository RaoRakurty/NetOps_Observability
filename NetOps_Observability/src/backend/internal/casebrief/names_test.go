// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"slices"
	"strings"
	"testing"
)

func TestSourceNames(t *testing.T) {
	a, b := "vmanage:nmsi-0011223344556677", "vmanage:nmsi-8899aabbccddeeff"
	for _, c := range []struct{ in, want []string }{
		{[]string{a, "r-1"}, []string{"vManage", "r-1"}},
		{[]string{a, b}, []string{"vManage (nmsi-0011223344556677)", "vManage (nmsi-8899aabbccddeeff)"}},
		{[]string{"acme:nmsi-0011223344556677"}, []string{"the controller"}},
		{[]string{"vmanage-lab", "r-1:192.0.2.1"}, []string{"vmanage-lab", "r-1:192.0.2.1"}}, // a device's own name is never replaced
	} {
		if got := SourceNames(c.in); !slices.Equal(got, c.want) {
			t.Errorf("SourceNames(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

func TestNumbersAreRounded(t *testing.T) {
	for v, want := range map[float64]string{42.17857142857143: "42.2", 45: "45", 0.1: "0.1", 0.0123456: "0.012", 0: "0", -14.26: "-14.3", 1200.04: "1200", 99.97: "99.9"} {
		if got := number(v); got != want {
			t.Errorf("number(%v) = %q, want %q", v, got, want)
		}
	}
}

// One event reported by the controller and by the router itself, and only the router reported
// the recovery: "no recovery recorded" would deny what the case holds, and "recovered" would
// speak for the controller.
func TestARecoveryTheOtherReporterSaw(t *testing.T) {
	const controller = "vmanage:nmsi-0011223344556677"
	both := func(open bool, other ob) Brief {
		in := []ob{{kind: "controller_bfd_down", dev: "edge-1", id: "e1", by: controller, at: 0}, other}
		if open {
			return writeOpen(in...)
		}
		return write(nil, in...)
	}
	for _, open := range []bool{false, true} {
		b := both(open, ob{kind: "controller_bfd_down", dev: "edge-1", id: "e1", at: 1, back: 2})
		if want := "edge-1 reported its recovery at 18:00:02 UTC. vManage recorded none."; !strings.Contains(b.Now.Text, want) || strings.Contains(b.Now.Text, "o recovery") {
			t.Errorf("open %v: %q, want %q", open, b.Now.Text, want)
		}
		if b.Incident.State != "partial" {
			t.Errorf("open %v: the state is %q", open, b.Incident.State)
		}
		// The controller files the same edge under another object type.
		if b := both(open, ob{kind: "controller_bfd_down", dev: "edge-1", id: "e1", typ: "path", at: 1, back: 2}); !strings.Contains(b.Now.Text, "edge-1 reported its recovery at 18:00:02 UTC. vManage recorded none.") {
			t.Errorf("open %v, another object type: %q", open, b.Now.Text)
		}
		// Another device, another kind of event, and a recovery before the last report say nothing.
		for _, o := range []ob{{kind: "controller_bfd_down", dev: "edge-2", id: "e2", at: 1, back: 2}, {kind: "bgp_peer_down", dev: "edge-1", id: "e1", at: 1, back: 2}, {kind: "controller_bfd_down", dev: "edge-1", id: "e1", at: -5, back: -1}} {
			if b := both(open, o); strings.Contains(b.Now.Text, "reported its recovery") {
				t.Errorf("open %v, %s of %s: %q", open, o.kind, o.dev, b.Now.Text)
			}
		}
	}
}

// The list of facts says what the ticket job would do, as the ticket line does.
func TestTheTicketRowOfAClosedCase(t *testing.T) {
	row := func(open bool, policy string) string {
		b := Compose(Input{Open: open, TicketPolicy: policy, FaultClaim: "suspected", Observations: []Observation{{ID: "s", Kind: "bgp_peer_down", Observer: "r-1", Class: ClassFault, At: t0, Object: Object{Type: "device", Name: "r-1", Device: "r-1", DeviceID: "r-1"}}}})
		for _, r := range b.Incident.Rows {
			if r.Key == "ticket_policy" {
				return r.Value
			}
		}
		return ""
	}
	for _, c := range []struct {
		open   bool
		policy string
		want   string
	}{{true, "open", "Eligible for a ticket"}, {true, "hold", "On hold"}, {false, "open", "Would qualify if the case were open"}, {false, "hold", "Would not qualify if the case were open"}} {
		if got := row(c.open, c.policy); got != c.want {
			t.Errorf("open %v, policy %s: %q, want %q", c.open, c.policy, got, c.want)
		}
	}
}
