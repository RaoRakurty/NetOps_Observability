// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casebrief

import (
	"strings"
	"testing"
)

// claims_test.go: no sentence claims more than its event recorded. Found in the review of seven
// lab cases on 28 December 2026.

func said(b Brief) string {
	parts := []string{b.Text(), b.Location.Text, b.Escalate.Text, b.Incident.Established}
	for _, ls := range [][]Line{b.Executive, b.Boundary, b.Evidence} {
		for _, l := range ls {
			parts = append(parts, l.Text)
		}
	}
	return strings.Join(parts, "\n")
}

// Lost control connections and BFD sessions are named as that. They do not show that a site lost
// its traffic, or that every connection of an edge was lost.
func TestLostSessionsAreNotALostSite(t *testing.T) {
	bfd := func(dev, id string, at, back float64) ob {
		return ob{kind: "controller_bfd_down", dev: dev, id: id, obj: dev + "/a to x/a", typ: "tunnel", at: at, back: back}
	}
	one := []ob{lost("edge-1", "e1", "c1", "vsmart(3)", 0, 26), lost("edge-1", "e1", "c2", "vmanage(5)", 1, 25), bfd("edge-1", "e1", 1, 5)}
	several := append(append([]ob{}, one...), lost("edge-2", "e2", "c1", "vsmart(3)", 2, 0), bfd("edge-2", "e2", 2, 6))
	for name, obs := range map[string][]ob{"one edge": one, "several edges": several, "one session": one[:1]} {
		b := write(nil, obs...)
		text := said(b)
		for _, bad := range []string{"site connection", "sites lost", "lost its control", "lost their", "management link", "its connection to the SD-WAN controller"} {
			if strings.Contains(text, bad) {
				t.Errorf("%s: %q claims more than the sessions show:\n%s", name, bad, text)
			}
		}
		if !strings.Contains(strings.ToLower(b.Executive[0].Text), "control connection") {
			t.Errorf("%s: the manager is not told what was lost: %q", name, b.Executive[0].Text)
		}
	}
}

// An unknown cause says nothing about a recurrence.
func TestAnUnknownCauseIsNoForecast(t *testing.T) {
	obs := []ob{{kind: "link_state_change", dev: "r1", obj: "Gi1", typ: "interface", state: "down", back: 60}}
	for cause, want := range map[string]string{"not_determined": "The cause has not been determined.", "possible": "The cause is not confirmed.",
		"likely": "The cause is not confirmed.", "confirmed": "Its cause is known."} {
		b := writeCase(Input{FaultClaim: "suspected", CauseClaim: cause}, obs)
		last := b.Executive[len(b.Executive)-1].Text
		if !strings.HasPrefix(last, want) || strings.Contains(said(b), "recur") {
			t.Errorf("%s: %q", cause, last)
		}
	}
}

// An event that says a session changed state, and not to which one, is neither a failure nor
// something to recover from.
func TestAStateNobodyRecordedStaysUnknown(t *testing.T) {
	for _, kind := range []string{"bgp_adjacency_change", "ospf_adjacency_change", "bfd_session_flap"} {
		for _, open := range []bool{true, false} {
			b := writeCase(Input{Open: open, FaultClaim: "suspected"}, []ob{{kind: kind, dev: "r1", peer: "192.0.2.5", by: "vManage"}})
			text := said(b)
			for _, bad := range []string{"ecover", "went down", "failed", "alternate path"} {
				if strings.Contains(text, bad) {
					t.Errorf("%s open=%v: %q assumes a state nobody recorded:\n%s", kind, open, bad, text)
				}
			}
			if !strings.HasPrefix(b.Now.Text, "Unknown. No later state") || b.Incident.State != "unknown" {
				t.Errorf("%s open=%v: state %q: %q", kind, open, b.Incident.State, b.Now.Text)
			}
			if last := b.Executive[len(b.Executive)-1].Text; !strings.Contains(last, "current state") || !strings.Contains(last, "recent changes") {
				t.Errorf("%s: the manager is not told what to ask for: %q", kind, last)
			}
		}
	}
	down := writeCase(Input{Open: true, FaultClaim: "suspected"}, []ob{{kind: "bgp_adjacency_change", dev: "r1", peer: "192.0.2.5", state: "down"}})
	if down.Incident.State != "open" || !strings.Contains(down.Now.Text, "No recovery has been recorded") {
		t.Errorf("a recorded failure lost its state: %q %q", down.Incident.State, down.Now.Text)
	}
}

// A sentence for managers tells what was recorded. "is" would say that it still goes on.
func TestThePlainSentenceIsInThePast(t *testing.T) {
	for kind, term := range vocabulary {
		for _, now := range []string{"is ", "are ", "has ", "shows ", "cannot ", "does "} {
			if strings.HasPrefix(term.Does, now) {
				t.Errorf("%s: %q is written as present", kind, term.Does)
			}
		}
	}
	v, base := 71.0, 22.0
	in := Input{Open: true, Observations: []Observation{{ID: "s0", Kind: "device_resource_anomaly", Class: ClassFault, Observer: "r1", At: t0, Severity: "high",
		Object: Object{Type: "device", Name: "r1", Device: "r1"}, Details: map[string]string{"resource": "cpu"}, Value: &v, Baseline: &base}}}
	b := Compose(in)
	if !strings.HasPrefix(b.Headline.Text, "CPU utilization increased") || !strings.Contains(b.Executive[0].Text, "used more CPU than usual") {
		t.Errorf("%q / %q", b.Headline.Text, b.Executive[0].Text)
	}
	low := 3.0
	in.Observations[0].Value = &low
	if h := Compose(in).Headline.Text; strings.Contains(h, "increased") {
		t.Errorf("a falling reading increased: %q", h)
	}
}

func TestTheCountIsWrittenAsSentences(t *testing.T) {
	b := writeCase(Input{Counter: &Counter{Records: 48, Objects: 12}}, []ob{{kind: "login_activity", dev: "r1", class: ClassChange}})
	for _, l := range b.Executive {
		if !strings.HasSuffix(l.Text, ".") {
			t.Errorf("no full stop: %q", l.Text)
		}
	}
	if text := said(b); !strings.Contains(text, "no incident") || !strings.Contains(strings.ToLower(text), "no action is needed for this count") {
		t.Errorf("%s", text)
	}
}

// Only a failure is called one: "no fault established" stood beside "The origin of the failure is
// not verified" for a router whose CPU utilization increased.
func TestTheLocationSentenceCallsOnlyAFailureAFailure(t *testing.T) {
	for want, kinds := range map[string][]string{
		"failure": {"bgp_peer_down", "controller_control_connection_loss", "bfd_down"},
		"change":  {"device_restart", "device_resource_anomaly", "bgp_adjacency_change"},
	} {
		for _, k := range kinds {
			b := writeCase(Input{}, []ob{{kind: k, dev: "r1"}})
			if !strings.Contains(b.Location.Text, "The origin of the "+want+" is not verified.") {
				t.Errorf("%s: %q, want the word %q", k, b.Location.Text, want)
			}
		}
	}
}

// One claim about the place: verified by the device's own record, suspected where the evidence on
// the measured path points, and unknown for everything else.
func TestTheLocationClaim(t *testing.T) {
	loss := ob{kind: "probe_loss", dev: "probe-1", obj: "probe-1->10.0.0.9", typ: "path", class: ClassFailed}
	bgp := ob{kind: "bgp_peer_down", dev: "r1", peer: "192.0.2.5"}
	for name, c := range map[string]struct {
		in   Input
		obs  []ob
		want string
	}{
		"a session only":               {Input{}, []ob{bgp}, LocationUnknown},
		"a failed check":               {Input{}, []ob{loss}, LocationUnknown},
		"the path points at a device":  {Input{Suspect: "r7"}, []ob{loss}, LocationSuspected},
		"the path of another failure":  {Input{Suspect: "r7"}, []ob{bgp}, LocationUnknown},
		"the path points at this one":  {Input{Suspect: "r1"}, []ob{bgp}, LocationSuspected},
		"the device's own denial":      {Input{Path: &Path{DeniedBy: "fw-1", Target: "10.0.0.9", Flow: "TCP/443"}, Suspect: "r7"}, []ob{loss}, LocationVerified},
		"a confirmed fault, no record": {Input{FaultClaim: "confirmed"}, []ob{bgp}, LocationUnknown},
	} {
		b := writeCase(c.in, c.obs)
		if b.Incident.Location != c.want || b.Incident.LocationVerified != (c.want == LocationVerified) {
			t.Errorf("%s: %q, want %q", name, b.Incident.Location, c.want)
		}
		if says := strings.Contains(b.Location.Text, "Suspected at "+c.in.Suspect); says != (c.want == LocationSuspected) {
			t.Errorf("%s: %q", name, b.Location.Text)
		}
	}
	if got := Compose(Input{}).Incident.Location; got != LocationUnknown {
		t.Errorf("an empty case: %q", got)
	}
}
