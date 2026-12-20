// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package bgpwatch

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// pages counts peer-down pages (the measurement-lost notice is not a page).
func pages(alerts []Alert) int {
	n := 0
	for _, a := range alerts {
		if a.Rule == "bgp_peer_down" {
			n++
		}
	}
	return n
}

// Governance policy 1 (2026-12-20): a down peer that vanishes from the report
// stays open; when it is reported again and MEASURED up, its page resolves.
// Until then the vanished peer's state was dropped and the page could never
// resolve on its own.
func TestVanishedDownPeerResolvesWhenMeasuredUpLater(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	run := func(ps ...PeerObservation) {
		t.Helper()
		h.setPeers("acme", ps...)
		h.advance(time.Minute)
		if err := h.eval.EvaluateTenant(ctx, "acme"); err != nil {
			t.Fatal(err)
		}
	}
	down := PeerObservation{DeviceID: "edge-r1", Peer: "10.0.0.5", State: "down"}
	run(down)
	if n := h.eval.Metrics().PeerDownUnreported.Load(); n != 0 {
		t.Fatalf("a reported peer is not unreported: %d", n)
	}
	run()                                                                         // vanished
	run(PeerObservation{DeviceID: "edge-r1", Peer: "10.0.0.5", State: "unknown"}) // seen, not measured
	run()                                                                         // vanished again
	fired, resolved, _ := h.snapshot()
	if pages(fired) != 1 || len(resolved) != 0 {
		t.Fatalf("absence and an unmeasured state are not recovery: pages %d resolved %d", pages(fired), len(resolved))
	}
	if n := h.eval.Metrics().PeerDownUnreported.Load(); n != 2 {
		t.Fatalf("two passes held an unreported open peer, counted %d", n)
	}
	run(PeerObservation{DeviceID: "edge-r1", Peer: "10.0.0.5", State: "up"})
	if _, resolved, _ = h.snapshot(); len(resolved) != 1 {
		t.Fatalf("a measured up after vanishing must resolve the open page: %+v", resolved)
	}
	run(PeerObservation{DeviceID: "edge-r1", Peer: "10.0.0.5", State: "up"})
	if _, resolved, _ = h.snapshot(); len(resolved) != 1 {
		t.Fatalf("one resolve only: %+v", resolved)
	}
	// Down again after the resolve: a new page, not a held one.
	run(down)
	if fired, _, _ = h.snapshot(); pages(fired) != 2 {
		t.Fatalf("a new episode pages: %d", pages(fired))
	}
}

// A vanished peer that comes back still down does not page twice.
func TestVanishedDownPeerReturningDownDoesNotRepage(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	down := PeerObservation{DeviceID: "edge-r1", Peer: "10.0.0.5", State: "down"}
	for _, ps := range [][]PeerObservation{{down}, nil, {down}} {
		h.setPeers("acme", ps...)
		h.advance(time.Minute)
		if err := h.eval.EvaluateTenant(ctx, "acme"); err != nil {
			t.Fatal(err)
		}
	}
	if fired, _, _ := h.snapshot(); pages(fired) != 1 {
		t.Fatalf("still the same open page: %d", pages(fired))
	}
}

func TestEvictOldestHeldIsBoundedAndDeterministic(t *testing.T) {
	t0 := time.Unix(1_700_000_000, 0)
	m := map[string]time.Time{}
	for i := 0; i < 7; i++ {
		m[fmt.Sprintf("d|p%d", i)] = t0.Add(time.Duration(i%3) * time.Minute)
	}
	if n := evictOldestHeld(m, 10); n != 0 || len(m) != 7 {
		t.Fatalf("under bound: evicted %d, kept %d", n, len(m))
	}
	if n := evictOldestHeld(m, 5); n != 2 || len(m) != 5 {
		t.Fatalf("over bound: evicted %d, kept %d", n, len(m))
	}
	// Two of the three oldest (offset 0: p0, p3, p6) went; the tie broke by key.
	for _, k := range []string{"d|p0", "d|p3"} {
		if _, ok := m[k]; ok {
			t.Errorf("%s should have been evicted", k)
		}
	}
	if _, ok := m["d|p6"]; !ok {
		t.Error("d|p6 ties on age but sorts last: it stays")
	}
}
