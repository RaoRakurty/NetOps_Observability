// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"testing"

	"netops/backend/internal/casepriority"
)

func sessSig(kind, etype, id string, attrs map[string]any) map[string]any {
	return map[string]any{"kind": kind, "entity_type": etype, "entity_id": id, "ts": "2026-12-19T10:00:00Z", "attrs": attrs}
}

func TestBGPAnotherSessionUpIsAPeerTheFaultDoesNotName(t *testing.T) {
	sess := map[string]Sessions{"edge-1": {BGP: map[string]int{"10.0.0.1": 1, "10.0.0.2": 6}}}
	down := []map[string]any{sessSig("bgp_adjacency_change", "device", "edge-1", map[string]any{"peer": "10.0.0.1"})}
	if a := sessionFacts("bgp_adjacency_change", down, sess); a[casepriority.OtherPathUp] != true {
		t.Fatalf("another established peer: %v", a)
	}
	// The established peer is the one the fault names (it came back): nothing else is known up.
	back := []map[string]any{sessSig("bgp_adjacency_change", "device", "edge-1", map[string]any{"peer": "10.0.0.2"})}
	if a := sessionFacts("bgp_adjacency_change", back, map[string]Sessions{"edge-1": {BGP: map[string]int{"10.0.0.2": 6}}}); a != nil {
		t.Fatalf("its own session coming back is not another path: %v", a)
	}
	// Every peer down.
	all := map[string]Sessions{"edge-1": {BGP: map[string]int{"10.0.0.1": 1, "10.0.0.2": 3}}}
	if a := sessionFacts("bgp_adjacency_change", down, all); a == nil || a[casepriority.OtherPathUp] != false {
		t.Fatalf("every session down: %v", a)
	}
	// A fault with no peer cannot tell its own session from another's.
	noPeer := []map[string]any{sessSig("BGPAllPeersDown", "device", "edge-1", nil)}
	if a := sessionFacts("BGPAllPeersDown", noPeer, sess); a != nil {
		t.Fatalf("no peer named, one up: %v, want unknown", a)
	}
	if a := sessionFacts("BGPAllPeersDown", noPeer, all); a == nil || a[casepriority.OtherPathUp] != false {
		t.Fatalf("no peer named, none up: %v", a)
	}
	// A controller session entity "<device>:<peer>".
	ctl := []map[string]any{sessSig("bgp_adjacency_change", "device", "edge-1:10.0.0.1", map[string]any{"peer_id": "10.0.0.1"})}
	if a := sessionFacts("bgp_adjacency_change", ctl, sess); a[casepriority.OtherPathUp] != true {
		t.Fatalf("controller session entity: %v", a)
	}
}

func TestSessionsUnknownStaysUnknown(t *testing.T) {
	sig := []map[string]any{sessSig("bgp_adjacency_change", "device", "edge-1", map[string]any{"peer": "10.0.0.1"})}
	for name, sess := range map[string]map[string]Sessions{
		"no read":          nil,
		"other device":     {"edge-2": {BGP: map[string]int{"10.0.0.9": 6}}},
		"device no series": {"edge-1": {}},
	} {
		if a := sessionFacts("bgp_adjacency_change", sig, sess); a != nil {
			t.Errorf("%s: %v, want unknown", name, a)
		}
	}
	two := []map[string]any{sig[0], sessSig("bgp_adjacency_change", "device", "edge-2", map[string]any{"peer": "10.0.0.3"})}
	if a := sessionFacts("bgp_adjacency_change", two, map[string]Sessions{"edge-1": {BGP: map[string]int{"x": 6}}}); a != nil {
		t.Errorf("a fault over two devices: %v", a)
	}
	path := []map[string]any{sessSig("controller_bfd_down", "path", "tunnel-7", nil)}
	if a := sessionFacts("controller_bfd_down", path, map[string]Sessions{"tunnel-7": {HasTunnels: true, TunnelsUp: 3}}); a != nil {
		t.Errorf("a tunnel entity is not a device: %v", a)
	}
	ipsec := []map[string]any{sessSig("ipsec_tunnel_status", "device", "edge-1", nil)}
	if a := sessionFacts("ipsec_tunnel_status", ipsec, map[string]Sessions{"edge-1": {HasTunnels: true, TunnelsUp: 3}}); a != nil {
		t.Errorf("an IPsec tunnel is not a BFD session: %v", a)
	}
}

func TestTunnelsAndControllers(t *testing.T) {
	bfd := []map[string]any{sessSig("controller_bfd_down", "path", "t1", map[string]any{"origin_device": "Edge-1"})}
	for _, tc := range []struct {
		s             Sessions
		other, severl any
	}{
		{Sessions{HasTunnels: true, TunnelsUp: 2, TunnelsDown: 1}, true, false},
		{Sessions{HasTunnels: true, TunnelsUp: 1, TunnelsDown: 3}, true, true},
		{Sessions{HasTunnels: true, TunnelsDown: 2}, false, true},
		{Sessions{HasTunnels: true}, nil, nil},
	} {
		a := sessionFacts("controller_bfd_down", bfd, map[string]Sessions{"edge-1": tc.s})
		got := func(q casepriority.Question) any {
			if v, ok := a[q]; ok {
				return v
			}
			return nil
		}
		if got(casepriority.OtherPathUp) != tc.other || got(casepriority.SeveralDown) != tc.severl {
			t.Errorf("%+v: %v", tc.s, a)
		}
	}
	ctl := []map[string]any{sessSig("controller_control_connection_loss", "device", "edge-1", nil)}
	if a := sessionFacts("controller_control_connection_loss", ctl, map[string]Sessions{"edge-1": {HasControllers: true, ControllersUp: 1, ControllersDown: 1}}); a[casepriority.OtherPathUp] != true {
		t.Errorf("one controller still up: %v", a)
	}
	if a := sessionFacts("OMPNoControllers", ctl, map[string]Sessions{"edge-1": {HasControllers: true, ControllersDown: 2}}); a == nil || a[casepriority.OtherPathUp] != false {
		t.Errorf("no controller up: %v", a)
	}
}

func TestTheSessionFactsMoveTheLevel(t *testing.T) {
	sig := []map[string]any{sessSig("bgp_adjacency_change", "device", "edge-1", map[string]any{"peer": "10.0.0.1"})}
	level := func(sess map[string]Sessions) casepriority.Level {
		a := sessionFacts("bgp_adjacency_change", sig, sess)
		a[casepriority.CoreOrHub], a[casepriority.WANEdgeDevice] = false, false // an access router
		f := casepriority.Fault{Kind: "bgp_adjacency_change", Where: "edge-1", Answers: a}
		return casepriority.Assess([]casepriority.Fault{f}).Level
	}
	alone := level(map[string]Sessions{"edge-1": {BGP: map[string]int{"10.0.0.1": 1}}})
	backed := level(map[string]Sessions{"edge-1": {BGP: map[string]int{"10.0.0.1": 1, "10.0.0.2": 6}}})
	if alone >= backed { // P1 < P2 < … : the last session down is more urgent
		t.Fatalf("the last BGP session down (%v) is not more urgent than one with another up (%v)", alone, backed)
	}
}
