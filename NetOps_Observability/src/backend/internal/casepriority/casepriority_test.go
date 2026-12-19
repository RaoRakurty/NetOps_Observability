// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package casepriority

import (
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// Fixtures are synthetic and vendor-neutral: the rules never read a vendor.
func fault(kind, where string, a Answers) Fault { return Fault{Kind: kind, Where: where, Answers: a} }

func TestTheRulesAsANetworkEngineerWouldSetThem(t *testing.T) {
	for _, tc := range []struct {
		name string
		f    Fault
		want Level
	}{
		{"last WAN link of a branch", fault("link_state_change", "branch-12 Gi0/0", Answers{WANLink: true, OtherPathUp: false}), P1},
		{"one of two WAN links", fault("link_state_change", "branch-12 Gi0/0", Answers{WANLink: true, OtherPathUp: true, CoreOrHub: false}), P3},
		{"one of two WAN links at a hub", fault("InterfaceDown", "dc-edge-1 Te1/1", Answers{WANLink: true, OtherPathUp: true, CoreOrHub: true}), P2},
		{"last uplink of an access switch", fault("if_state_anomaly", "acc-3 Gi1/0/48", Answers{WANLink: false, Uplink: true, OtherPathUp: false}), P2},
		{"one of two uplinks", fault("if_state_anomaly", "acc-3 Gi1/0/48", Answers{WANLink: false, Uplink: true, OtherPathUp: true}), P3},
		{"a user port", fault("link_state_change", "acc-3 Gi1/0/7", Answers{WANLink: false, Uplink: false}), P4},
		{"core router down alone", fault("DeviceUnreachable", "core-1", Answers{CoreOrHub: true, PeerDeviceUp: false}), P1},
		{"core router down, twin up", fault("DeviceUnreachable", "core-1", Answers{CoreOrHub: true, PeerDeviceUp: true}), P2},
		{"only WAN edge of a site", fault("controller_device_unreachable", "branch-7 edge", Answers{CoreOrHub: false, WANEdgeDevice: true, PeerDeviceUp: false}), P1},
		{"one of two site edges", fault("DeviceUnreachable", "branch-7 edge-2", Answers{CoreOrHub: false, WANEdgeDevice: true, PeerDeviceUp: true}), P3},
		{"access switch down", fault("DeviceUnreachable", "acc-9", Answers{CoreOrHub: false, WANEdgeDevice: false}), P2},
		{"site silent, collector reaches others", fault("SiteCollectionLost", "site 40", Answers{SecondWitness: false, CollectorReachesOther: true}), P1},
		{"site silent, may be our own path", fault("SiteCollectionLost", "site 40", Answers{SecondWitness: false, CollectorReachesOther: false}), P2},
		{"all tunnels of a site", fault("controller_bfd_down", "branch-3", Answers{ThreeSites: false, OtherPathUp: false}), P1},
		{"some tunnels", fault("controller_tunnel_state", "branch-3", Answers{ThreeSites: false, OtherPathUp: true, SeveralDown: true}), P3},
		{"one tunnel of many", fault("ipsec_tunnel_status", "branch-3", Answers{ThreeSites: false, OtherPathUp: true, SeveralDown: false}), P4},
		{"hub tunnels to 3+ sites", fault("TunnelDown", "hub-1", Answers{ThreeSites: true}), P1},
		{"one controller connection", fault("OMPPeerDown", "branch-3", Answers{ThreeSites: false, OtherPathUp: true}), P4},
		{"every controller connection of an edge", fault("OMPNoControllers", "branch-3", Answers{ThreeSites: false}), P2},
		{"controller lost from 3+ sites", fault("controller_control_connection_loss", "", Answers{ThreeSites: true}), P1},
		{"all BGP of a WAN edge", fault("BGPAllPeersDown", "branch-3", Answers{CoreOrHub: false, WANEdgeDevice: true}), P1},
		{"all BGP of an access device", fault("BGPAllPeersDown", "lab-1", Answers{CoreOrHub: false, WANEdgeDevice: false}), P2},
		{"one of several BGP sessions", fault("bgp_adjacency_change", "branch-3", Answers{OtherPathUp: true, CoreOrHub: false}), P3},
		{"one of several BGP sessions on core", fault("bgp_state_anomaly", "core-1", Answers{OtherPathUp: true, CoreOrHub: true}), P2},
		{"BGP never established", fault("BGPPeerNotEstablished", "branch-3", nil), P4},
		{"last OSPF neighbor of core", fault("ospf_adjacency_change", "core-1", Answers{OtherPathUp: false, CoreOrHub: true}), P1},
		{"last IS-IS neighbor of an access box", fault("isis_adjacency_change", "acc-1", Answers{OtherPathUp: false, CoreOrHub: false, WANEdgeDevice: false}), P2},
		{"one of several neighbors on distribution", fault("igp_state_anomaly", "dist-1", Answers{OtherPathUp: true, CoreOrHub: false, DistributionDevice: true}), P2},
		{"one of several neighbors on access", fault("igp_state_anomaly", "acc-1", Answers{OtherPathUp: true, CoreOrHub: false, DistributionDevice: false}), P3},
		{"VTEP down", fault("vtep_state_change", "leaf-4", nil), P2},
		{"gateway failed over", fault("fhrp_state_change", "dist-1", nil), P3},
		{"wireless controller failover", fault("wireless_wlc_member_failover", "wlc-1", nil), P2},
		{"one AP down", fault("wireless_ap_down", "ap-12", Answers{ThreeAccessPoints: false}), P3},
		{"three APs down at a site", fault("wireless_ap_down", "ap-12", Answers{ThreeAccessPoints: true}), P2},
		{"radio quality", fault("wireless_retry_rate_high", "ap-12 5GHz", nil), P4},
		{"complete loss from two places", fault("probe_loss", "branch-3 to dc", Answers{CompleteLoss: true, TwoVantages: true}), P1},
		{"complete loss from one place", fault("probe_loss", "branch-3 to dc", Answers{CompleteLoss: true, TwoVantages: false}), P2},
		{"partial loss", fault("probe_loss", "branch-3 to dc", Answers{CompleteLoss: false}), P3},
		{"latency only", fault("probe_rtt_anomaly", "branch-3 to dc", nil), P3},
		{"errors on a WAN link", fault("if_crc", "branch-3 Gi0/0", Answers{WANLink: true}), P3},
		{"errors on a user port", fault("if_errors", "acc-3 Gi1/0/7", Answers{WANLink: false, Uplink: false}), P4},
		{"sustained CPU on core", fault("CriticalCPU", "core-1", Answers{CoreOrHub: true}), P3},
		{"CPU on access", fault("HighCPU", "acc-1", Answers{CoreOrHub: false}), P4},
		{"core restarted", fault("DeviceRebooted", "core-1", Answers{CoreOrHub: true}), P3},
		{"branch device restarted", fault("device_restart", "branch-3", Answers{CoreOrHub: false}), P4},
		{"power supply failed on core", fault("PowerSupplyFailed", "core-1", Answers{CoreOrHub: true}), P2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := Assess([]Fault{tc.f})
			if r.Level != tc.want || len(r.Unknowns) != 0 {
				t.Fatalf("%s, unknowns %v, want %s: %s", r.Level, r.Unknowns, tc.want, r.Reason)
			}
			if r.State == "" || r.Width == "" || !strings.HasSuffix(r.Reason, ".") {
				t.Fatalf("incomplete result: %+v", r)
			}
		})
	}
}

// Every combination of unknown facts, for every class: an unknown never makes a
// P1, never hides a fault in P4, and is always named when it matters.
func TestUnknownsNeverMakeP1AndAreNamed(t *testing.T) {
	all := make([]Question, 0, len(wording))
	for q := range wording {
		all = append(all, q)
	}
	sort.Slice(all, func(i, j int) bool { return all[i] < all[j] })
	for class := range rules {
		kind := kindOf(t, class)
		levels := map[Level]bool{}
		for mask := 0; mask < 1<<len(all); mask += 97 { // a spread of partial answer sets
			a := Answers{}
			for i, q := range all {
				if mask&(1<<i) != 0 {
					a[q] = mask&(1<<((i+3)%len(all))) != 0
				}
			}
			r := Assess([]Fault{fault(kind, "x", a)})
			levels[r.Level] = true
			if len(r.Unknowns) == 0 {
				continue
			}
			if r.Level == P1 {
				t.Fatalf("%s: P1 with unknowns %v", class, r.Unknowns)
			}
			if !strings.Contains(r.Reason, "Not known: ") {
				t.Fatalf("%s: unknowns not named: %s", class, r.Reason)
			}
			full := Assess([]Fault{fault(kind, "x", nil)})
			if r.Level.moreUrgent(full.Level) {
				t.Fatalf("%s: knowing more made it worse than knowing nothing (%s < %s)", class, r.Level, full.Level)
			}
		}
		if levels[NotAssessed] {
			t.Fatalf("%s: a covered kind came out not assessed", class)
		}
	}
}

func kindOf(t *testing.T, c Class) string {
	t.Helper()
	var ks []string
	for k, kc := range kinds {
		if kc == c {
			ks = append(ks, k)
		}
	}
	if len(ks) == 0 {
		t.Fatalf("class %s has no kind", c)
	}
	sort.Strings(ks)
	return ks[0]
}

func TestNothingKnownSaysWhatCouldMakeItP1(t *testing.T) {
	r := Assess([]Fault{fault("link_state_change", "branch-12 Gi0/0", Answers{WANLink: true, CoreOrHub: false})})
	want := "branch-12 Gi0/0: a link is down. Not known: whether another path is carrying the traffic. If none is, this is P1."
	if r.Level != P2 || r.CouldBe != P1 || r.Reason != want || r.State != "" {
		t.Fatalf("got %s %q, want P2 %q", r.Level, r.Reason, want)
	}
	if len(r.Unknowns) != 1 || r.Unknowns[0].Question != OtherPathUp {
		t.Fatalf("unknowns = %v", r.Unknowns)
	}
	// An unknown that cannot change the answer is not shown.
	r = Assess([]Fault{fault("TunnelDown", "hub-1", Answers{ThreeSites: true})})
	if r.Level != P1 || len(r.Unknowns) != 0 {
		t.Fatalf("hub tunnels: %+v", r)
	}
	// Several open questions: no single "If".
	r = Assess([]Fault{fault("DeviceUnreachable", "x", nil)})
	if r.Level != P2 || !strings.HasSuffix(r.Reason, "At worst this is P1.") || len(r.Unknowns) < 2 {
		t.Fatalf("device with no facts: %+v", r)
	}
}

func TestCauseAndSeverityAreNotInputs(t *testing.T) {
	// Fault has no verdict or severity field, by design; this pins the reason
	// text so it never starts describing the cause either.
	for _, f := range []Fault{fault("link_state_change", "b", Answers{WANLink: true, OtherPathUp: false}), fault("DeviceUnreachable", "c", nil)} {
		if r := Assess([]Fault{f}); regexp.MustCompile(`(?i)cause|confirmed|suspected|critical`).MatchString(r.Reason) {
			t.Fatalf("reason talks about the cause or severity: %s", r.Reason)
		}
	}
}

func TestCaseTakesItsWorstFault(t *testing.T) {
	faults := []Fault{
		fault("if_crc", "b Gi0/1", Answers{WANLink: false, Uplink: false}),
		fault("link_state_change", "b Gi0/0", Answers{WANLink: true, OtherPathUp: false}),
		fault("bgp_adjacency_change", "b", Answers{OtherPathUp: false, CoreOrHub: false, WANEdgeDevice: true}),
	}
	r := Assess(faults)
	// Two P1s: the broader class (the link) sets the headline, whatever the order.
	if r.Level != P1 || r.Class != LinkDown {
		t.Fatalf("got %+v", r)
	}
	rev := []Fault{faults[2], faults[1], faults[0]}
	if Assess(rev).Reason != r.Reason {
		t.Fatal("the order of the faults changed the result")
	}
}

func TestInferredFaultIsNotP1(t *testing.T) {
	f := fault("link_state_change", "b", Answers{WANLink: true, OtherPathUp: false})
	f.Inferred = true
	if r := Assess([]Fault{f}); r.Level != P2 || r.CouldBe != P1 || !strings.Contains(r.Reason, "not P1") {
		t.Fatalf("%+v", r)
	}
}

func TestModifiers(t *testing.T) {
	down := fault("link_state_change", "b Gi0/0", Answers{WANLink: true, OtherPathUp: false})

	planned := down
	planned.Planned = true
	r := Assess([]Fault{planned})
	if r.Level != P4 || !r.Planned || r.WouldBe != P1 || !strings.HasPrefix(r.Reason, "Planned work. Without the maintenance window this would be P1.") {
		t.Fatalf("planned: %+v", r)
	}
	// One fault outside the window: the window explains nothing.
	if r := Assess([]Fault{planned, fault("DeviceUnreachable", "core", Answers{CoreOrHub: true, PeerDeviceUp: true})}); r.Planned || r.Level != P1 {
		t.Fatalf("partly planned: %+v", r)
	}

	shut := down
	shut.OperatorShut = true
	if r := Assess([]Fault{shut}); r.Level != P4 || !strings.HasPrefix(r.Reason, "Shut down by an operator") {
		t.Fatalf("shut: %+v", r)
	}
	// What broke because of the shutdown sets the priority.
	if r := Assess([]Fault{shut, fault("BGPAllPeersDown", "b", Answers{WANEdgeDevice: true})}); r.Level != P1 || r.Class != BGPDown {
		t.Fatalf("shut plus consequence: %+v", r)
	}

	rec := down
	rec.Recovered = true
	if r := Assess([]Fault{rec}); r.Level != P4 || r.State != Recovered {
		t.Fatalf("recovered: %+v", r)
	}
	if r := Assess([]Fault{rec, fault("if_crc", "b Gi0/1", Answers{WANLink: true})}); r.Level != P3 {
		t.Fatalf("recovered plus open: %+v", r)
	}
}

func TestUnclassifiedIsNeverAQuietP4(t *testing.T) {
	r := Assess([]Fault{fault("device_alarm", "b", nil)})
	if r.Level != NotAssessed || r.Level.String() != "Not assessed" || !strings.Contains(r.Reason, "device_alarm") {
		t.Fatalf("%+v", r)
	}
	// Covered faults still decide; the uncovered kind stays listed.
	r = Assess([]Fault{fault("device_alarm", "b", nil), fault("if_crc", "b", Answers{WANLink: true})})
	if r.Level != P3 || len(r.NotClassified) != 1 {
		t.Fatalf("%+v", r)
	}
	// Context alone is not a case to prioritise, and not a P4 either.
	if r := Assess([]Fault{fault("device_config_change", "b", nil)}); r.Level != NotAssessed {
		t.Fatalf("context: %+v", r)
	}
}

// The engine's own kind table (significance.py) and this one must agree: every
// kind the engine knows is either classified here or a known open gap.
func TestEveryEngineKindIsClassified(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "correlation", "significance.py"))
	if err != nil {
		t.Fatal(err)
	}
	unclassifiedOnPurpose := map[string]bool{"device_alarm": true, "controller_alarm": true} // the engine itself calls these unknown
	for _, m := range regexp.MustCompile(`(?m)^\s+kind="([a-z0-9_]+)"`).FindAllSubmatch(src, -1) {
		k := string(m[1])
		if _, ok := ClassOf(k); !ok && !unclassifiedOnPurpose[k] {
			t.Errorf("engine kind %q has no priority class", k)
		}
	}
}

// Every network alert rule maps to a class; platform alerts (the stack's own
// health) are not network incidents.
func TestEveryNetworkAlertIsClassified(t *testing.T) {
	src, err := os.ReadFile(filepath.Join("..", "..", "..", "config", "rules.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	network := regexp.MustCompile(`^(Device|Site|Interface|Link|BGP|OMP|OSPF|ISIS|Tunnel|Optic|Temperature|Fan|Power|HighCPU|CriticalCPU|HighMemory|CriticalMemory|StorageUtil|StorageWill|Firewall|Experience(Availability|Latency|Path)|Admin|Traffic|Sustained|MemoryLeak|CPUBaseline|Generic)`)
	for _, m := range regexp.MustCompile(`(?m)^\s+- alert: (\w+)`).FindAllSubmatch(src, -1) {
		a := string(m[1])
		if !network.MatchString(a) {
			continue
		}
		if _, ok := ClassOf(a); !ok {
			t.Errorf("network alert %s has no priority class", a)
		}
	}
}

func TestEveryClassHasARuleAndAWording(t *testing.T) {
	for _, c := range kinds {
		if c == NotAFault {
			continue
		}
		if rules[c] == nil {
			t.Errorf("class %s has no rule", c)
		}
		if _, ok := classRank[c]; !ok {
			t.Errorf("class %s has no place in the order", c)
		}
	}
	for c, r := range rules {
		if _, asks := titles[c]; !asks {
			if _, _, u := explore(r, nil, nil); len(u) > 0 {
				t.Errorf("class %s asks questions but has no title for when they are open", c)
			}
		}
	}
}
