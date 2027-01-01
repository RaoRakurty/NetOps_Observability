// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"errors"
	"testing"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/tunnelview"
	"netops/backend/nms"
)

// A lost tunnel is sent under the tenant of the edge that saw it, once, and again when the bus
// did not take it. Two tenants use the same addresses.
func TestTunnelChangesReachTheEngineUnderTheirOwnTenant(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Second)
	loss := collectors.OverlayChange{At: now.Add(-time.Minute), SystemIP: "10.0.0.2", LocalColor: "mpls", RemoteColor: "mpls", State: "down"}
	acme := collectors.OverlayDeviceFacts{SystemIP: "10.0.0.1"}
	for i := range tunnelEventBatch + 1 {
		c := loss
		c.At = c.At.Add(-time.Duration(i) * time.Second / 10)
		acme.Changes = append(acme.Changes, c)
	}
	in := tunnelview.FoldInput{DevTenant: map[string]string{"a1": "acme", "g1": "globex"}, Facts: map[string]collectors.OverlayDeviceFacts{
		"a1": acme, "g1": {SystemIP: "10.0.0.1", Changes: []collectors.OverlayChange{loss}}}}
	s, taken := &server{}, map[string]int{}
	broken := false
	produce := func(_ context.Context, topic string, recs []proxyRecord) (int, error) {
		if broken {
			return 0, errors.New("the bus is down")
		}
		if topic != nms.TopicMetrics || len(recs) > tunnelEventBatch {
			t.Errorf("%d records on %s", len(recs), topic)
		}
		for _, r := range recs {
			e, ok := r.Value.(tunnelview.Event)
			if !ok || r.Key != e.TenantID || e.Device != map[string]string{"acme": "a1", "globex": "g1"}[r.Key] {
				t.Fatalf("record %+v under the key %q", r.Value, r.Key)
			}
			taken[r.Key]++
		}
		return len(recs), nil
	}
	broken = true
	s.sendTunnelChanges(context.Background(), in, now, produce)
	broken = false
	for range 3 {
		s.sendTunnelChanges(context.Background(), in, now, produce)
	}
	if taken["acme"] != tunnelEventBatch+1 || taken["globex"] != 1 || len(taken) != 2 {
		t.Errorf("taken: %+v", taken)
	}
}
