// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

const pathDay = "2026-07-12 "

func pt(hms string) time.Time {
	t, _ := parseChTS(pathDay + hms)
	return t
}

func failedCheck(hms string, extra map[string]any) map[string]any {
	e := map[string]any{"attrs": `{"probe_kind":"tcp","target":"10.60.10.10:443"}`}
	for k, v := range extra {
		e[k] = v
	}
	return testSig("probe_loss", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "crit", pathDay+hms, true, e)
}

func checkPassed(hms string) map[string]any {
	return testSig("probe_loss_clear", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "info", pathDay+hms, false,
		map[string]any{"attrs": `{"probe_kind":"tcp","target":"10.60.10.10:443"}`})
}

// trace builds a stored trace; "" is a hop that did not answer.
func trace(id, hms string, reached bool, hops ...string) PathCandidate {
	c := PathCandidate{ObservationID: id, VantageID: "prober-dal", Destination: "10.60.10.10", Method: "traceroute_tcp",
		Protocol: "tcp", Port: 443, SourceAddress: "10.1.1.5", ObservedAt: pt(hms), Reached: reached}
	for i, a := range hops {
		h := MeasuredHop{TTL: i + 1}
		rtt, loss := float64(i+1), 0.0
		h.MinRTTms, h.LossPct = &rtt, &loss // the store writes 0 for silent hops too
		if a != "" {
			h.Address, h.Replied = a, true
			if a == "10.9.0.7" {
				h.Name = "wan-pe-07"
			}
		}
		c.Hops = append(c.Hops, h)
	}
	return c
}

func denial(hms string, change func(a map[string]string)) map[string]any {
	a := map[string]string{"action": "DENY", "srcaddr": "10.1.1.5", "dstaddr": "10.60.10.10", "dstport": "443", "protocol": "tcp", "rule": "block-crm"}
	if change != nil {
		change(a)
	}
	b, _ := json.Marshal(a)
	return testSig("firewall_deny", "device_telemetry", "fw-dc-02", "device", "fw-dc-02", "high", pathDay+hms, true, map[string]any{"attrs": string(b), "source": "syslog"})
}

// assertNoLocation: nothing in the finding may name a failed device or hop.
func assertNoLocation(t *testing.T, f PathFinding) {
	t.Helper()
	if f.Denial != nil || f.State == PathBlockVerified {
		t.Fatalf("a failure location was claimed: %+v", f)
	}
	if f.Path != nil {
		for _, h := range f.Path.Hops {
			if h.Role == "denied" {
				t.Fatalf("hop %d is marked as the failed hop: %+v", h.TTL, f)
			}
		}
	}
	b, _ := json.Marshal(f)
	for _, bad := range []string{"failed at", "failed hop", "denied the", "caused the outage", "the break is"} {
		if strings.Contains(strings.ToLower(string(b)), bad) {
			t.Fatalf("the text claims a location (%q): %s", bad, b)
		}
	}
}

func TestPathLastReplyIsNeverTheFailure(t *testing.T) {
	sigs := []map[string]any{failedCheck("18:00:00", nil), failedCheck("18:05:00", nil)}
	f := BuildPathFinding(sigs, []PathCandidate{trace("t1", "18:04:30", false, "10.1.0.1", "10.2.0.1", "10.9.0.7", "", "", "")}, false, TopologyContext{})
	assertNoLocation(t, f)
	if f.State != PathLocationUnknown || f.Headline != "The last reply came from hop 3" ||
		f.Statement != "There is no evidence that wan-pe-07 caused the failure." {
		t.Fatalf("finding = %+v", f)
	}
	if got := len(f.Path.Hops); got != 6 {
		t.Fatalf("silent hops must stay on the path, got %d hops", got)
	}
	for _, h := range f.Path.Hops[3:] {
		if h.Replied || h.MinRTTms != nil || h.LossPct != nil {
			t.Fatalf("a silent hop must carry no reading: %+v", h)
		}
	}
	if f.Path.LastReplyTTL != 3 || f.Path.Hops[2].Role != "last_reply" {
		t.Fatalf("last reply = %+v", f.Path)
	}
}

func TestPathNothingAnswered(t *testing.T) {
	f := BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil)}, []PathCandidate{trace("t1", "18:00:30", false, "", "")}, false, TopologyContext{})
	assertNoLocation(t, f)
	if !strings.HasPrefix(f.Headline, "No hop answered") || strings.Contains(f.Next.Text, " and .") {
		t.Fatalf("finding = %+v", f)
	}
}

func TestPathReachedDoesNotWarnAboutSilentHops(t *testing.T) {
	f := BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil)}, []PathCandidate{trace("t1", "18:00:30", true, "10.1.0.1", "", "10.60.10.10")}, false, TopologyContext{})
	assertNoLocation(t, f)
	if f.State != PathReached || strings.Contains(f.Headline, "last reply") {
		t.Fatalf("finding = %+v", f)
	}
	for _, h := range f.Path.Hops {
		if h.Role != "" {
			t.Fatalf("a complete path has no marked hop: %+v", h)
		}
	}
}

func TestPathDenialNamesTheDevice(t *testing.T) {
	sigs := []map[string]any{failedCheck("18:00:00", nil), denial("17:59:58", nil)}
	f := BuildPathFinding(sigs, []PathCandidate{trace("t1", "18:00:30", false, "10.1.0.1", "10.2.0.1", "")}, false, TopologyContext{})
	if f.State != PathBlockVerified || f.Denial == nil || f.Denial.Device != "fw-dc-02" || f.Next.Owner != "Security" {
		t.Fatalf("finding = %+v", f)
	}
	for _, h := range f.Path.Hops {
		if h.Role == "denied" {
			t.Fatalf("the denying device was not seen on the trace, so no hop may carry its mark: %+v", h)
		}
	}
	// Seen on the trace: its hop is marked.
	tr := trace("t1", "18:00:30", false, "10.1.0.1", "10.2.0.1")
	tr.Hops[1].Name = "fw-dc-02"
	f = BuildPathFinding(sigs, []PathCandidate{tr}, false, TopologyContext{})
	if f.Path.Hops[1].Role != "denied" {
		t.Fatalf("hop 2 is the denying device: %+v", f.Path.Hops)
	}
}

// Every field of the flow must match; one difference and the record names nothing.
func TestPathDenialNeedsTheWholeFlow(t *testing.T) {
	set := func(k, v string) func(map[string]string) { return func(a map[string]string) { a[k] = v } }
	cases := map[string]map[string]any{
		"other source":      denial("18:00:01", set("srcaddr", "10.1.1.6")),
		"other target":      denial("18:00:01", set("dstaddr", "10.60.10.11")),
		"other port":        denial("18:00:01", set("dstport", "80")),
		"other protocol":    denial("18:00:01", set("protocol", "udp")),
		"no source":         denial("18:00:01", set("srcaddr", "")),
		"allowed, not deny": denial("18:00:01", set("action", "ACCEPT")),
		"much earlier":      denial("17:30:00", nil),
		"much later":        denial("18:30:00", nil),
		"lab record":        denial("18:00:01", set("signal_purpose", "lab")),
	}
	for name, d := range cases {
		t.Run(name, func(t *testing.T) {
			f := BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil), d},
				[]PathCandidate{trace("t1", "18:00:30", false, "10.1.0.1", "")}, false, TopologyContext{})
			assertNoLocation(t, f)
		})
	}
	t.Run("source address not declared", func(t *testing.T) {
		tr := trace("t1", "18:00:30", false, "10.1.0.1", "")
		tr.SourceAddress = ""
		assertNoLocation(t, BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil), denial("18:00:01", nil)}, []PathCandidate{tr}, false, TopologyContext{}))
	})
	t.Run("two devices claim the flow", func(t *testing.T) {
		other := denial("18:00:02", nil)
		other["entity_id"] = "fw-dc-03"
		assertNoLocation(t, BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil), denial("18:00:01", nil), other},
			[]PathCandidate{trace("t1", "18:00:30", false, "10.1.0.1", "")}, false, TopologyContext{}))
	})
}

func TestPathTimeDecidesWhatATraceMeans(t *testing.T) {
	open := []map[string]any{failedCheck("18:00:00", nil), failedCheck("18:20:00", nil)}
	flapped := append(append([]map[string]any{}, open...), checkPassed("18:10:00"))
	ended := append(append([]map[string]any{}, open...), checkPassed("18:21:00"))
	cases := []struct {
		name string
		sigs []map[string]any
		at   string
		want string
	}{
		{"before", open, "17:59:59", PathBefore},
		{"at the first failure", open, "18:00:00", PathDuring},
		{"between failures", open, "18:12:00", PathDuring},
		{"one interval after the last failure", open, "18:21:30", PathDuring},
		{"long after", open, "18:23:00", PathAfter},
		{"recovered in between", flapped, "18:12:00", PathAfter},
		{"failed again", flapped, "18:20:30", PathDuring},
		{"after the recovery", ended, "18:21:30", PathAfter},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := BuildPathFinding(c.sigs, []PathCandidate{trace("t1", c.at, false, "10.1.0.1", "")}, false, TopologyContext{})
			assertNoLocation(t, f)
			if f.Path.Relation != c.want || (c.want == PathDuring) != (f.State == PathLocationUnknown) {
				t.Fatalf("relation = %s state = %s, want %s", f.Path.Relation, f.State, c.want)
			}
		})
	}
}

func TestPathMatchesOnlyItsOwnCheck(t *testing.T) {
	other := trace("t1", "18:00:30", false, "10.1.0.1", "")
	other.VantageID = "prober-lon"
	elsewhere := trace("t2", "18:00:30", false, "10.1.0.1", "")
	elsewhere.Destination = "10.60.10.11"
	cases := map[string]struct {
		sig  map[string]any
		cand PathCandidate
	}{
		"other vantage":     {failedCheck("18:00:00", nil), other},
		"other destination": {failedCheck("18:00:00", nil), elsewhere},
		"debug check":       {failedCheck("18:00:00", map[string]any{"probe_scope": "internal_self_probe"}), trace("t", "18:00:30", false, "10.1.0.1")},
		"lab check":         {failedCheck("18:00:00", map[string]any{"attrs": `{"probe_kind":"tcp","signal_purpose":"lab"}`}), trace("t", "18:00:30", false, "10.1.0.1")},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := BuildPathFinding([]map[string]any{c.sig}, []PathCandidate{c.cand}, false, TopologyContext{})
			if f.Path != nil || f.State != PathNone {
				t.Fatalf("a trace of something else was attached: %+v", f)
			}
		})
	}
}

func TestPathNamedTargetSaysWhyNothingMatches(t *testing.T) {
	s := failedCheck("18:00:00", map[string]any{"entity_id": "prober-dal->crm.example.net", "attrs": `{"probe_kind":"https","target":"https://crm.example.net/login"}`})
	f := BuildPathFinding([]map[string]any{s}, []PathCandidate{trace("t1", "18:00:30", false, "10.1.0.1")}, false, TopologyContext{})
	if f.Path != nil || len(f.Why) == 0 || !strings.Contains(f.Why[0].Text, "crm.example.net") {
		t.Fatalf("finding = %+v", f)
	}
	if probes, _, _ := PathTargets([]map[string]any{s}); len(probes) != 0 {
		t.Fatalf("a name must never be looked up in the path store: %+v", probes)
	}
}

func TestPathConflictingTracesClaimNoStop(t *testing.T) {
	sigs := []map[string]any{failedCheck("18:00:00", nil), failedCheck("18:05:00", nil), denial("18:01:00", nil)}
	for name, second := range map[string]PathCandidate{
		"different hop":     trace("t2", "18:04:00", false, "10.1.0.1", "10.2.0.99", ""),
		"different outcome": trace("t2", "18:04:00", true, "10.1.0.1", "10.2.0.1", "10.60.10.10"),
	} {
		t.Run(name, func(t *testing.T) {
			f := BuildPathFinding(sigs, []PathCandidate{trace("t1", "18:05:00", false, "10.1.0.1", "10.2.0.1", ""), second}, false, TopologyContext{})
			assertNoLocation(t, f)
			if f.State != PathConflict {
				t.Fatalf("state = %s", f.State)
			}
		})
	}
	// A silent hop in one of them is not a disagreement.
	f := BuildPathFinding(sigs[:2], []PathCandidate{trace("t1", "18:05:00", false, "10.1.0.1", "10.2.0.1", ""), trace("t2", "18:04:00", false, "10.1.0.1", "", "")}, false, TopologyContext{})
	if f.State != PathLocationUnknown || f.Path.Matches != 2 {
		t.Fatalf("finding = %+v", f)
	}
}

func TestPathReadFailureIsNotNoPath(t *testing.T) {
	f := BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil)}, nil, true, TopologyContext{})
	if f.State != PathUnread || !strings.Contains(f.Statement, "may exist") {
		t.Fatalf("finding = %+v", f)
	}
}

func TestPathTopologyIsNotAPath(t *testing.T) {
	topo := TopologyContext{Nodes: []TopoCtxNode{{ID: "a", Label: "cedge-60"}, {ID: "b", Label: "cedge-20"}},
		Edges: []TopoCtxEdge{{ID: "e", A: "a", B: "b", Relationship: "overlay"}}, Unmapped: []string{"10.9.9.9"}}
	f := BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil)}, nil, false, topo)
	assertNoLocation(t, f)
	if f.State != PathTopologyOnly || f.Path != nil || len(f.Membership) != 1 || f.Membership[0] != (PathMember{"cedge-60", "Overlay tunnel to", "cedge-20"}) {
		t.Fatalf("finding = %+v", f)
	}
}

func TestPathMixedAndOtherProtocolAreSaid(t *testing.T) {
	tr := trace("t1", "18:00:30", false, "10.1.0.1", "")
	tr.Protocol, tr.Method = "icmp", "traceroute_mixed"
	f := BuildPathFinding([]map[string]any{failedCheck("18:00:00", nil)}, []PathCandidate{tr}, false, TopologyContext{})
	b, _ := json.Marshal(f.Why)
	if !strings.Contains(string(b), "Mixed ICMP and TCP trace") || !strings.Contains(string(b), "can take another path") {
		t.Fatalf("scope = %s", b)
	}
}

func TestNearestTracesIsBoundedAndSkipsRepeats(t *testing.T) {
	p := PathProbes([]map[string]any{failedCheck("18:00:00", nil), failedCheck("18:30:00", nil)})[0]
	var in []PathCandidate
	for i := 0; i < 20; i++ {
		c := trace(fmt.Sprintf("t%d", i), fmt.Sprintf("18:%02d:00", i), false)
		in = append(in, c, c) // the store holds an unchanged run twice
	}
	got := NearestTraces(p, in, 3)
	if len(got) != 3 || got[0].ObservationID != "t19" || got[1].ObservationID != "t18" {
		t.Fatalf("picked %+v", got)
	}
}

// Azure and Google Cloud send one record per rule: the addresses of the first
// flow, the time of the last one. With more than one flow in it, that record does
// not say when the checked flow was denied, so it verifies nothing.
func TestPathDenialFromASummaryOfSeveralFlowsVerifiesNothing(t *testing.T) {
	for _, c := range []struct {
		provider string
		flows    float64
		want     bool
	}{{"azure", 40, false}, {"gcp", 2, false}, {"azure", 1, true}, {"aws", 480, true}} { // AWS sends one record per flow; its value is bytes
		d := denial("18:00:01", func(a map[string]string) { a["provider"] = c.provider })
		d["value"], d["metric_name"] = c.flows, "rejected_flow"
		sigs := []map[string]any{failedCheck("18:00:00", nil), d}
		f := BuildPathFinding(sigs, []PathCandidate{trace("o", "18:00:30", false, "10.1.0.1", "10.60.0.2")}, false, TopologyContext{})
		if got := f.State == PathBlockVerified; got != c.want {
			t.Errorf("%s record of %v: block verified = %v, want %v", c.provider, c.flows, got, c.want)
		}
	}
}
