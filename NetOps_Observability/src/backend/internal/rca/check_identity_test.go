// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"strings"
	"testing"
)

// Owner review 2026-12-25, section 2: a check is one service. The engine half is
// src/correlation/test_check_identity.py.

func serviceCheck(kind, hms, probeKind, target string, attached bool) map[string]any {
	return testSig(kind, "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "crit", pathDay+hms, attached,
		map[string]any{"attrs": fmt.Sprintf(`{"probe_kind":%q,"target":%q}`, probeKind, target)})
}

func portTrace(id, hms, proto string, port int, reached bool, hops ...string) PathCandidate {
	c := trace(id, hms, reached, hops...)
	c.Protocol, c.Port, c.Method = proto, port, "traceroute_"+proto
	return c
}

func recoveredBy(t *testing.T, fails []map[string]any, clears ...map[string]any) bool {
	t.Helper()
	return ReconcileRecovery(fails, clears).Confirmed
}

func TestOneServiceNeverRecoversAnother(t *testing.T) {
	const a443, a8443 = "10.60.10.10:443", "10.60.10.10:8443"
	fail := serviceCheck("probe_loss", "18:00:00", "tcp", a443, true)
	for name, clear := range map[string]map[string]any{
		"TCP/8443 loss clears":          serviceCheck("probe_loss_clear", "18:05:00", "tcp", a8443, false),
		"TCP/8443 response time clears": serviceCheck("probe_rtt_anomaly_clear", "18:05:00", "tcp", a8443, false),
		"ICMP clears":                   serviceCheck("probe_rtt_anomaly_clear", "18:05:00", "icmp", "10.60.10.10", false),
		"UDP on the same port clears":   serviceCheck("probe_rtt_anomaly_clear", "18:05:00", "udp", a443, false),
		"a clear that names no service": testSig("probe_rtt_anomaly_clear", "active_probe", "prober-dal", "path", "prober-dal->10.60.10.10", "info", pathDay+"18:05:00", false, nil),
	} {
		if recoveredBy(t, []map[string]any{fail}, clear) {
			t.Errorf("%s: TCP/443 reads as recovered", name)
		}
	}
	if !recoveredBy(t, []map[string]any{fail}, serviceCheck("probe_rtt_anomaly_clear", "18:05:00", "tcp", a443, false)) {
		t.Error("the same check passed again, and the case does not say so")
	}
}

func TestTwoFailedServicesNeedTwoRecoveries(t *testing.T) {
	both := []map[string]any{serviceCheck("probe_loss", "18:00:00", "tcp", "10.60.10.10:443", true), serviceCheck("probe_loss", "18:00:00", "tcp", "10.60.10.10:8443", true)}
	c443 := serviceCheck("probe_loss_clear", "18:05:00", "tcp", "10.60.10.10:443", false)
	c8443 := serviceCheck("probe_loss_clear", "18:06:00", "tcp", "10.60.10.10:8443", false)
	ra := ReconcileRecovery(both, []map[string]any{c8443})
	if ra.Confirmed || ra.Service.State != "partial" || !strings.Contains(ra.Service.Basis, "443") || strings.Contains(ra.Service.Basis, "8443") {
		t.Fatalf("one of two services recovered: %+v", ra.Service)
	}
	if !recoveredBy(t, both, c443, c8443) {
		t.Fatal("both services recovered")
	}
}

func TestPathProbesKeepServicesApart(t *testing.T) {
	got := PathProbes([]map[string]any{
		serviceCheck("probe_loss", "18:00:00", "tcp", "10.60.10.10:443", true),
		serviceCheck("probe_loss", "18:00:10", "tcp", "10.60.10.10:8443", true),
		serviceCheck("probe_loss", "18:00:20", "icmp", "10.60.10.10", true),
		serviceCheck("probe_loss_clear", "18:05:00", "tcp", "10.60.10.10:8443", false),
	})
	if len(got) != 3 {
		t.Fatalf("want three checks, got %+v", got)
	}
	for _, p := range got {
		if p.RecoveredAt.IsZero() == (p.Port == "8443") {
			t.Errorf("%s port %q: recovered at %v", p.Protocol, p.Port, p.RecoveredAt)
		}
	}
}

// A trace of another service is shown with its limits. It never says where the
// failed traffic went, and never gives the case a crossed device.
func TestATraceOfAnotherServiceIsContextOnly(t *testing.T) {
	sigs := []map[string]any{serviceCheck("probe_loss", "18:00:00", "tcp", "10.60.10.10:443", true)}
	for name, c := range map[string]PathCandidate{
		"another port":     portTrace("o", "18:00:30", "tcp", 8443, false, "10.1.0.1", "10.9.0.7", ""),
		"ICMP":             portTrace("o", "18:00:30", "icmp", 0, false, "10.1.0.1", "10.9.0.7", ""),
		"no port recorded": portTrace("o", "18:00:30", "tcp", 0, false, "10.1.0.1", "10.9.0.7", ""),
		"a complete one":   portTrace("o", "18:00:30", "tcp", 8443, true, "10.1.0.1", "10.9.0.7", "10.60.10.10"),
	} {
		f := BuildPathFinding(sigs, []PathCandidate{c}, false, TopologyContext{})
		assertNoLocation(t, f)
		if f.State != PathRelated || f.Path == nil || f.Path.SameService {
			t.Errorf("%s: state %q, path %+v", name, f.State, f.Path)
		}
		if p := briefPath(f); p != nil {
			t.Errorf("%s: the brief was given a path: %+v", name, p)
		}
		if !strings.Contains(f.Statement, "TCP port 443") {
			t.Errorf("%s: the statement does not name the failed service: %s", name, f.Statement)
		}
	}
}

func TestTheTraceOfTheFailedServiceWins(t *testing.T) {
	sigs := []map[string]any{serviceCheck("probe_loss", "18:00:00", "tcp", "10.60.10.10:443", true)}
	f := BuildPathFinding(sigs, []PathCandidate{
		portTrace("other", "18:00:01", "tcp", 8443, true, "10.1.0.1", "10.60.10.10"),
		portTrace("same", "18:00:40", "tcp", 443, false, "10.1.0.1", "10.9.0.7", ""),
	}, false, TopologyContext{})
	if f.State != PathLocationUnknown || f.Path.ObservationID != "same" || !f.Path.SameService || f.Path.TracePort != 443 {
		t.Fatalf("finding = %+v path = %+v", f, f.Path)
	}
}

func TestTheSameAddressWrittenTwoWaysIsOneAddress(t *testing.T) {
	if !sameAddress("2001:db8:60::10", "2001:DB8:60:0:0:0:0:10") {
		t.Fatal("one IPv6 address in two spellings")
	}
	for target, want := range map[string]string{"[2001:db8::1]:443": "443", "2001:db8::1": "", "https://[2001:db8::1]/x": "443", "h:443": "443", "h": ""} {
		if got := targetPort(target); got != want {
			t.Errorf("port of %q = %q, want %q", target, got, want)
		}
	}
}

// The owner's example, on the report's side: the route changed before the check failed.
func TestATraceFromBeforeTheMoveDoesNotShowTheFailedPath(t *testing.T) {
	sigs := []map[string]any{serviceCheck("probe_loss", "18:01:20", "tcp", "10.60.10.10:443", true)}
	f := BuildPathFinding(sigs, []PathCandidate{
		portTrace("old", "18:00:00", "tcp", 443, true, "10.1.0.1", "10.9.0.7", "10.60.10.10"),
		portTrace("new", "18:01:10", "tcp", 443, true, "10.1.0.1", "10.9.0.8", "10.60.10.10"),
	}, false, TopologyContext{})
	if f.Path == nil || f.Path.ObservationID != "new" {
		t.Fatalf("the trace nearest to the failure is not shown: %+v", f.Path)
	}
	if f.Path.Change != PathMoved || f.Path.Other == nil || f.Path.Other.ObservationID != "old" {
		t.Fatalf("the change of the path is not shown: %+v", f.Path)
	}
	assertNoLocation(t, f)
}

// The same private address in two VRFs: the check does not say which one it used.
func TestOneAddressInTwoNetworksIsNotTheCheckedOne(t *testing.T) {
	sigs := []map[string]any{serviceCheck("probe_loss", "18:00:00", "tcp", "10.60.10.10:443", true)}
	red, blue := portTrace("red", "18:00:30", "tcp", 443, false, "10.1.0.1", ""), portTrace("blue", "18:00:40", "tcp", 443, true, "10.2.0.1", "10.60.10.10")
	red.Network, blue.Network = "vrf-red", "vrf-blue"
	f := BuildPathFinding(sigs, []PathCandidate{red, blue}, false, TopologyContext{})
	if f.State != PathRelated || f.Path.Networks != 2 || briefPath(f) != nil || !strings.Contains(f.Statement, "2 network contexts") {
		t.Fatalf("finding = %+v path = %+v", f, f.Path)
	}
	if f := BuildPathFinding(sigs, []PathCandidate{red}, false, TopologyContext{}); f.State != PathLocationUnknown {
		t.Fatalf("one network: %s", f.State)
	}
}

// Part of the packets came back, so the target is reachable: the next step looks for
// the hop that loses them, not for a service that does not listen.
func TestPartialLossAsksForTheHop(t *testing.T) {
	for _, c := range readingCases(t) {
		if c.in.PathFinding.State != PathReached {
			continue
		}
		next := c.in.PathFinding.Next.Check
		if !strings.Contains(next, "packet loss at each hop") || strings.Contains(next, "service port") {
			t.Errorf("%s: %s", c.topic, next)
		}
	}
}

// The first view follows the same rule: one service passing is not the other's
// recovery, and two failing services are not one check that failed twice.
func TestTheFirstViewKeepsServicesApart(t *testing.T) {
	const a443, a8443 = "10.60.10.10:443", "10.60.10.10:8443"
	f1, f2 := serviceCheck("probe_rtt_anomaly", "18:00:00", "tcp", a443, true), serviceCheck("probe_rtt_anomaly", "18:00:10", "tcp", a8443, true)
	c1, c2 := serviceCheck("probe_rtt_anomaly_clear", "18:05:00", "tcp", a443, false), serviceCheck("probe_rtt_anomaly_clear", "18:05:10", "tcp", a8443, false)
	for i, s := range []map[string]any{f1, f2, c1, c2} {
		s["signal_id"] = string(rune('a' + i))
	}
	now := func(sigs ...map[string]any) string { return BuildReport(caseOf("suspected", sigs...)).Brief.Now.Text }
	if s := now(f1, c2); strings.Contains(s, "ecovered") {
		t.Errorf("TCP/8443 passed and TCP/443 reads as recovered: %q", s)
	}
	if s := now(f1, f2, c2); !strings.Contains(s, "TCP/8443 on 10.60.10.10 recovered") || !strings.Contains(s, "TCP/443 on 10.60.10.10 last") {
		t.Errorf("one of two services recovered: %q", s)
	}
	if s := now(f1, f2, c1, c2); !strings.HasPrefix(s, "Recovered") {
		t.Errorf("both services recovered: %q", s)
	}
	l1, l2 := serviceCheck("probe_loss", "18:00:00", "tcp", a443, true), serviceCheck("probe_loss", "18:00:10", "tcp", a8443, true)
	l1["signal_id"], l2["signal_id"], l1["value"], l2["value"] = "x", "y", 100.0, 100.0
	if s := BuildReport(caseOf("suspected", l1, l2)).Brief.Finding.Text; !strings.Contains(s, "failed the checks of TCP/443 and TCP/8443") {
		t.Errorf("two failing services: %q", s)
	}
}
