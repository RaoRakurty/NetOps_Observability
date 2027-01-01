// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"strings"
	"testing"
	"time"
)

// flap_test.go: the headings of an unstable tunnel and of a busy device (owner, 2026-12-31).

const mplsTunnel = "10.0.0.1/mpls|10.0.0.2/mpls"

// flap is one report of an unstable tunnel or session. losses 0 = the count was not recorded.
func flap(kind, by, object, typ string, losses string, over time.Duration, at, back time.Duration) Observation {
	o := Observation{ID: by + object + at.String(), Kind: kind, Observer: by, Class: ClassFault, Severity: "warn", At: t0.Add(at),
		Object: Object{Type: typ, Name: object}, Details: map[string]string{}, AwaitsRecovery: back == 0, Node: "path:" + object + ":" + kind}
	if typ == "device" {
		o.Object.Device = object
	}
	if losses != "" {
		o.Details["losses"], o.Details["first_loss"] = losses, t0.Add(at-over).Format(time.RFC3339Nano)
	}
	if back > 0 {
		o.RecoveredAt = t0.Add(back)
	}
	return o
}

func TestAnUnstableTunnelIsNamedByWhatWasMeasured(t *testing.T) {
	named := func(o Observation, dev string) Observation { o.Object.Device = dev; return o }
	peer := func(o Observation) Observation { o.Details["peer"] = "192.0.2.9"; return o }
	for _, c := range []struct {
		name string
		obs  Observation
		want string
	}{
		{"count and time recorded", flap("tunnel_flap", "edge-1", mplsTunnel, "path", "3", 8*time.Minute, 0, 0), "MPLS tunnel flapped 3 times in 8 minutes"},
		{"neither recorded", flap("tunnel_flap", "edge-1", mplsTunnel, "path", "", 0, 0, 0), "Suspected MPLS tunnel instability"},
		{"one loss is no flapping", flap("tunnel_flap", "edge-1", mplsTunnel, "path", "1", time.Minute, 0, 0), "Suspected MPLS tunnel instability"},
		{"a count without a time", flap("tunnel_flap", "edge-1", mplsTunnel, "path", "3", 0, 0, 0), "Suspected MPLS tunnel instability"},
		{"a count that is no number", flap("tunnel_flap", "edge-1", mplsTunnel, "path", "many", time.Minute, 0, 0), "Suspected MPLS tunnel instability"},
		{"a third transport", flap("tunnel_flap", "edge-1", "10.0.0.1/metro-east|10.0.0.2/metro-east", "path", "4", 45*time.Second, 0, 0), "Metro-east tunnel flapped 4 times in 45 seconds"},
		{"another transport at each end", flap("tunnel_flap", "edge-1", "10.0.0.1/mpls|10.0.0.2/lte", "path", "", 0, 0, 0), "Suspected MPLS to LTE tunnel instability"},
		{"IPv6 ends", flap("tunnel_flap", "edge-1", "2001:db8::1/mpls|2001:db8::2/mpls", "path", "", 0, 0, 0), "Suspected MPLS tunnel instability"},
		{"a tunnel with a name of its own", named(flap("tunnel_flap", "fw-1", "HUB1-VPN", "tunnel", "3", time.Minute, 0, 0), "fw-1"), "Tunnel HUB1-VPN on fw-1 flapped 3 times in 1 minute"},
		{"the same, not measured", named(flap("tunnel_flap", "fw-1", "HUB1-VPN", "tunnel", "", 0, 0, 0), "fw-1"), "Suspected instability of tunnel HUB1-VPN on fw-1"},
		{"a device and no tunnel", flap("tunnel_flap", "edge-1", "edge-1", "device", "", 0, 0, 0), "Suspected tunnel instability on edge-1"},
		{"a BGP session", peer(flap("bgp_peer_flap", "r-1", "r-1", "device", "5", 9*time.Minute, 0, 0)), "BGP session to 192.0.2.9 on r-1 flapped 5 times in 9 minutes"},
		{"a BGP session, not measured", peer(flap("bgp_peer_flap", "r-1", "r-1", "device", "", 0, 0, 0)), "Suspected instability of the BGP session to 192.0.2.9 on r-1"},
	} {
		b := Compose(Input{FaultClaim: "suspected", Observations: []Observation{c.obs}})
		if b.Headline.Text != c.want {
			t.Errorf("%s: %q, want %q", c.name, b.Headline.Text, c.want)
		}
		if all := said(b); strings.Contains(all, "is flapping") || strings.Contains(all, "/mpls") || strings.Contains(all, "|") {
			t.Errorf("%s: a heading says that it flaps now, or a line prints a raw id:\n%s", c.name, all)
		}
	}
}

// The ends, the reporters and what was counted stand under the heading; where nothing was
// counted, the line says that flapping cannot be assessed.
func TestTheLineUnderAnUnstableTunnel(t *testing.T) {
	two := []Observation{flap("tunnel_flap", "edge-1", mplsTunnel, "path", "3", 8*time.Minute, 0, 0), flap("tunnel_flap", "edge-2", mplsTunnel, "path", "3", 8*time.Minute, 6*time.Second, 0)}
	got := Compose(Input{FaultClaim: "suspected", Observations: two}).Finding.Text
	want := "Endpoints: 10.0.0.1 ↔ 10.0.0.2. Reported by edge-1 and edge-2. The tunnel went down 3 times between " +
		t0.Add(-8*time.Minute).UTC().Format("2 Jan 15:04:05") + " UTC and " + t0.UTC().Format("15:04:05") + " UTC, and came back in between. The cause has not been determined."
	if got != want {
		t.Errorf("counted:\n got %s\nwant %s", got, want)
	}
	got = Compose(Input{FaultClaim: "suspected", Observations: []Observation{flap("tunnel_flap", "edge-1", mplsTunnel, "path", "", 0, 0, 0)}}).Finding.Text
	if !strings.HasPrefix(got, "Endpoints: 10.0.0.1 ↔ 10.0.0.2. Reported by edge-1 at ") || !strings.Contains(got, "was not recorded, so repeated flapping cannot be assessed.") {
		t.Errorf("not counted: %s", got)
	}
	// A second, longer count of the same tunnel replaces the first one, with its own time.
	later := flap("tunnel_flap", "edge-1", mplsTunnel, "path", "5", 9*time.Minute, 4*time.Minute, 0)
	if got := Compose(Input{Observations: []Observation{two[0], later}}).Headline.Text; got != "MPLS tunnel flapped 5 times in 9 minutes" {
		t.Errorf("the last count: %q", got)
	}
}

func TestTheTunnelIsUpDownOrUnknown(t *testing.T) {
	at := func(d time.Duration) string { return t0.Add(d).UTC().Format("15:04") + " UTC" }
	lost := flap("tunnel_flap", "edge-1", mplsTunnel, "path", "3", 8*time.Minute, 0, 0)
	back := flap("tunnel_flap", "edge-1", mplsTunnel, "path", "3", 8*time.Minute, 0, 2*time.Minute)
	lapsed := lost
	lapsed.LapsedAt = t0.Add(-time.Minute) // it came back between two losses: that is what flapping is
	far := flap("tunnel_flap", "edge-2", mplsTunnel, "path", "3", 8*time.Minute, 0, 2*time.Minute)
	for _, c := range []struct {
		name  string
		in    Input
		obs   []Observation
		has   []string
		state string
	}{
		{"came back", Input{}, []Observation{back}, []string{"Tunnel up when last reported, at ", at(2 * time.Minute), "No later loss is recorded."}, "recovered"},
		{"open case, last record a loss", Input{Open: true}, []Observation{lost}, []string{"Tunnel down when last reported, at ", at(0), "No recovery observation is recorded."}, "open"},
		{"closed case, last record a loss", Input{}, []Observation{lost}, []string{"Tunnel state unknown. It was last reported down at ", "no recovery observation is recorded."}, "open"},
		{"up between two losses", Input{Open: true}, []Observation{lapsed}, []string{"Tunnel down when last reported"}, "failed_again"},
		{"later records unread", Input{RecoveryUnread: true}, []Observation{lost}, []string{"Tunnel state unknown.", "Later recovery records could not be read."}, "unknown"},
		{"the ends disagree", Input{}, []Observation{lost, far}, []string{"Tunnel state unknown. edge-1 last reported it down at ", "edge-2 reported it up at "}, "partial"},
		{"merged", Input{MergedInto: "P-1"}, []Observation{lost}, []string{"Tunnel state unknown.", "This case was merged into P-1."}, "open"},
	} {
		c.in.Observations = c.obs
		c.in.Linked = [][2]string{{"path:" + mplsTunnel + ":tunnel_flap", "path:" + mplsTunnel + ":tunnel_flap"}}
		b := Compose(c.in)
		for _, w := range c.has {
			if !strings.Contains(b.Now.Text, w) {
				t.Errorf("%s: %q does not say %q", c.name, b.Now.Text, w)
			}
		}
		if b.Incident.State != c.state {
			t.Errorf("%s: state %q, want %q", c.name, b.Incident.State, c.state)
		}
	}
}

// Why the case ended and why it has no ticket are two answers.
func TestTheCaseAndTheTicketHaveTheirOwnReasons(t *testing.T) {
	lost, back := flap("tunnel_flap", "edge-1", mplsTunnel, "path", "", 0, 0, 0), flap("tunnel_flap", "edge-1", mplsTunnel, "path", "", 0, 0, time.Minute)
	closed := Closure{At: t0.Add(16 * time.Minute), Reason: "quiet", Quiet: 15 * time.Minute}
	when := t0.Add(16*time.Minute).UTC().Format("2 Jan 15:04") + " UTC"
	for _, c := range []struct {
		name string
		in   Input
		obs  Observation
		want string
	}{
		{"quiet, fault not over", Input{Closure: closed}, lost, "Closed at " + when + ": nothing new was reported for 15 minutes. That does not show that the fault ended."},
		{"quiet, fault over", Input{Closure: closed}, back, "Closed at " + when + ": nothing new was reported for 15 minutes."},
		{"limit", Input{Closure: Closure{At: closed.At, Reason: "limit"}}, lost, "Closed at " + when + ": the limit of open cases was reached. That does not show that the fault ended."},
		{"an older case", Input{Closure: Closure{At: closed.At}}, lost, "Closed at " + when + ". The reason for closing was not recorded."},
		{"a reason no one knows", Input{Closure: Closure{Reason: "x"}}, lost, "Closed. The reason for closing was not recorded."},
		{"open", Input{Open: true}, lost, ""},
		{"merged", Input{MergedInto: "P-1"}, lost, "Merged into P-1."},
	} {
		c.in.TicketPolicy, c.in.TicketReason, c.in.Observations = "hold", "suspected but severity below critical", []Observation{c.obs}
		b := Compose(c.in)
		if b.Case.Text != c.want {
			t.Errorf("%s: %q, want %q", c.name, b.Case.Text, c.want)
		}
		if strings.Contains(b.Ticket.Text, "closed") {
			t.Errorf("%s: the ticket line answers for the case: %q", c.name, b.Ticket.Text)
		}
	}
	b := Compose(Input{TicketPolicy: "hold", TicketReason: "suspected but severity below critical", Observations: []Observation{lost}})
	if b.Ticket.Text != "Not opened under the current policy: no fault is confirmed and the severity is below critical." {
		t.Errorf("ticket: %q", b.Ticket.Text)
	}
}

func TestTheNextCheckOfAnUnstableTunnel(t *testing.T) {
	n := Compose(Input{Observations: []Observation{flap("tunnel_flap", "edge-1", mplsTunnel, "path", "", 0, 0, 0)}}).Next
	for _, w := range []string{"state changes of tunnel 10.0.0.1 ↔ 10.0.0.2 (MPLS) at both ends", "interface and address each end uses", "loss and error counters, and configuration changes"} {
		if !strings.Contains(n.Check, w) {
			t.Errorf("%q does not say %q", n.Check, w)
		}
	}
	if len(n.Outcomes) != 2 || !strings.Contains(n.Outcomes[0].Then, "underlay") || !strings.Contains(n.Outcomes[1].Then, "MTU and keepalives") {
		t.Errorf("outcomes %+v", n.Outcomes)
	}
}

// ── a busy device ────────────────────────────────────────────────────────────

func load(kind string, value, usual, limit string, at, back time.Duration) Observation {
	num := map[string]float64{"100": 100, "95": 95, "60": 60, "34": 34}
	o := Observation{ID: kind + at.String(), Kind: kind, Observer: "edge-1", Class: ClassFault, Severity: "warn", At: t0.Add(at),
		Object: Object{Type: "device", Name: "edge-1", Device: "edge-1"}, Details: map[string]string{"resource": "cpu", "unit": "%"}, Node: "device:edge-1:" + kind}
	if v, ok := num[value]; ok {
		o.Value = &v
	}
	if v, ok := num[usual]; ok {
		o.Baseline = &v
	}
	if limit != "" {
		o.Details["limit"] = limit
	}
	if back > 0 {
		o.RecoveredAt = t0.Add(back)
	}
	return o
}

func TestTheHeadingOfABusyDevice(t *testing.T) {
	since := load(sustainedLoad, "95", "", "90", 0, 0)
	since.Since = t0.Add(-5 * time.Minute)
	for _, c := range []struct {
		name          string
		obs           Observation
		heading, line string
	}{
		{"an increase", load("device_resource_anomaly", "100", "34", "", 0, 4*time.Minute), "CPU utilization increased on edge-1", "CPU: 100 %, usual 34 % · Duration: 4 minutes · Service impact: Not established."},
		{"one reading", load("device_resource_anomaly", "60", "34", "", 0, 0), "CPU utilization increased on edge-1", "Duration: Not measured, one reading · Service impact: Not established."},
		{"high for the whole window", since, "Sustained high CPU utilization on edge-1", "CPU: 95 %, limit 90 % · Duration: at least 5 minutes · Service impact: Not established."},
		{"no reading", load("device_resource_anomaly", "", "", "", 0, 0), "CPU utilization left its normal range on edge-1", "CPU: no value recorded"},
	} {
		b := Compose(Input{Observations: []Observation{c.obs}})
		if b.Headline.Text != c.heading || !strings.Contains(b.Finding.Text, c.line) {
			t.Errorf("%s:\n%s\n%s", c.name, b.Headline.Text, b.Finding.Text)
		}
	}
}

// A measured loss leads. The CPU is named beside it only as a suspicion, and only when it was at
// its limit at that time, on a device the engine related to the loss, with no other cause named.
func TestPacketLossWithABusyDevice(t *testing.T) {
	v := 12.0
	loss := Observation{ID: "loss", Kind: "probe_loss", Observer: "probe-1", Class: ClassDegraded, Severity: "high", At: t0.Add(time.Minute), Value: &v,
		Object: Object{Type: "path", Name: "probe-1->edge-1"}, Details: map[string]string{}, Node: "path:probe-1->edge-1:probe_loss"}
	pair := func(kind string) [][2]string { return [][2]string{{loss.Node, "device:edge-1:" + kind}} }
	const rise = "device_resource_anomaly"
	const suspected = "; CPU saturation suspected"
	for _, c := range []struct {
		name string
		in   Input
		cpu  Observation
		want bool
	}{
		{"at its limit and related", Input{Linked: pair(rise)}, load(rise, "95", "34", "", 0, 0), true},
		{"high for the whole window", Input{Linked: pair(sustainedLoad)}, load(sustainedLoad, "95", "", "90", 0, 0), true},
		{"above usual only", Input{Linked: pair(rise)}, load(rise, "60", "34", "", 0, 0), false},
		{"not related", Input{}, load(rise, "95", "34", "", 0, 0), false},
		{"over before the loss", Input{Linked: pair(rise)}, load(rise, "95", "34", "", 0, 30*time.Second), false},
		{"after the loss", Input{Linked: pair(rise)}, load(rise, "95", "34", "", 10*time.Minute, 0), false},
		{"another cause is named", Input{Linked: pair(rise), CauseClaim: "possible", Cause: "a failed link"}, load(rise, "95", "34", "", 0, 0), false},
		{"a platform whose CPU always reads high", Input{Linked: pair("device_cpu_context")}, load("device_cpu_context", "95", "34", "", 0, 0), false},
	} {
		c.in.Observations = []Observation{loss, c.cpu}
		got := Compose(c.in).Headline.Text
		if !strings.HasPrefix(got, "Packet loss") || strings.Contains(got, suspected) != c.want {
			t.Errorf("%s: %q", c.name, got)
		}
	}
	c := Compose(Input{Linked: pair(rise), Observations: []Observation{loss, load(rise, "95", "34", "", 0, 0)}})
	if c.Headline.Text != "Packet loss on edge-1; CPU saturation suspected" {
		t.Errorf("the owner's heading: %q", c.Headline.Text)
	}
}
