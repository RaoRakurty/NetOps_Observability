// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package nms

import (
	"fmt"
	"slices"
	"testing"
	"time"
)

func TestTunnelLossBecomesOneEventAndOneClear(t *testing.T) {
	const a, b = "10.0.0.1:biz-internet-10.0.0.2:mpls", "10.0.0.2:mpls-10.0.0.1:biz-internet"
	start := time.Date(2026, 7, 12, 18, 0, 0, 0, time.UTC)
	type read struct {
		tunnel string
		loss   float64
		bucket int
	}
	for _, tc := range []struct {
		name  string
		reads []read
		want  []string
	}{
		{"over the threshold, held, then normal", []read{{a, 9.6, 0}, {a, 8, 1}, {a, 1.5, 2}, {a, 0, 3}, {a, 0, 4}}, []string{"tunnel_degraded@0", "tunnel_degraded_clear@3"}},
		{"at the threshold and below", []read{{a, 2, 0}, {a, 1.9, 1}, {a, 0, 2}}, nil},
		{"both ends: cleared when both are normal", []read{{a, 5, 0}, {b, 5, 0}, {a, 0, 1}, {b, 4, 1}, {b, 0, 2}}, []string{"tunnel_degraded@0", "tunnel_degraded@0", "tunnel_degraded_clear@2"}},
		{"an old bucket read again ends nothing", []read{{a, 5, 1}, {a, 0, 1}}, []string{"tunnel_degraded@1"}},
		{"returns", []read{{a, 5, 0}, {a, 0, 1}, {a, 5, 2}}, []string{"tunnel_degraded@0", "tunnel_degraded_clear@1", "tunnel_degraded@2"}},
		{"not a tunnel, not a percentage", []read{{"gre-1", 50, 0}, {a, 400, 0}, {a, -1, 0}}, nil},
	} {
		tr := NewVManageAutoTransformer()
		var got []string
		ids := map[string]bool{}
		for _, r := range tc.reads {
			at := start.Add(time.Duration(r.bucket) * vmanageAggBucket)
			raw := fmt.Sprintf(`{"data":[{"entry_time":%d,"count":6,"name":%q,"latency":4,"jitter":1,"loss_percentage":%g,"vqoe_score":8}]}`, at.UnixMilli(), r.tunnel, r.loss)
			batch, err := tr.TransformStream("t1", "i1", "approute", []byte(raw))
			if err != nil {
				t.Fatal(err)
			}
			for _, e := range batch.Events {
				got = append(got, fmt.Sprintf("%s@%d", e.NormalizedEventType, int(e.EventTime.Sub(start)/vmanageAggBucket)))
				if e.TunnelID != CanonicalTunnelID("10.0.0.1", "biz-internet", "10.0.0.2", "mpls") || ids[e.EventID] {
					t.Errorf("%s: tunnel %q, event id %q", tc.name, e.TunnelID, e.EventID)
				}
				ids[e.EventID] = true
			}
		}
		if !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, got, tc.want)
		}
	}
}

// §3a: the same overlay addresses in another tenant, or another controller, are other tunnels.
func TestTunnelLossIsPerTenantAndController(t *testing.T) {
	l := newVMTunnelLoss(2)
	at := time.Date(2026, 7, 12, 18, 0, 0, 0, time.UTC)
	const name = "10.0.0.1:mpls-10.0.0.2:mpls"
	if _, ok := l.event("t1", "i1", name, 5, 6, at); !ok {
		t.Fatal("no event")
	}
	if e, ok := l.event("t2", "i1", name, 0, 6, at.Add(time.Hour)); ok {
		t.Errorf("another tenant's reading ended it: %+v", e)
	}
	if e, ok := l.event("t2", "i1", name, 5, 6, at); !ok || e.TenantID != "t2" {
		t.Errorf("another tenant's loss was taken for the same: %+v", e)
	}
	if _, ok := l.event("t1", "i2", name, 5, 6, at); ok {
		t.Error("the memory grew past its bound")
	}
}
