// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import (
	"fmt"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

// benchReportInput is a case with n separate observations: five event kinds on
// n/5 devices, so nothing collapses into one line.
func benchReportInput(n int) ReportInput {
	kinds := []struct{ kind, class string }{{"bgp_adjacency_change", "control_plane"}, {"link_state_change", "device_telemetry"},
		{"ospf_adjacency_change", "control_plane"}, {"if_errors", "device_telemetry"}, {"probe_loss", "active_probe"}}
	start := time.Date(2026, 7, 12, 18, 0, 0, 0, time.UTC)
	sigs := make([]map[string]any, 0, n)
	for i := range n {
		k, dev := kinds[i%len(kinds)], fmt.Sprintf("edge-%03d", i/len(kinds))
		sigs = append(sigs, testSig(k.kind, k.class, dev, "interface", dev+":Gi0/0/"+fmt.Sprint(i%len(kinds)), "high",
			start.Add(time.Duration(i)*time.Second).Format("2006-01-02 15:04:05"), true, nil))
	}
	return ReportInput{ID: "a4249340-0000-4000-8000-000000000000", Meta: testMeta("open", "suspected", "", nil), Signals: sigs,
		Policy: ticketing.DefaultIncidentPolicy("t1"), Now: start.Add(2 * time.Hour)}
}

func BenchmarkBuildReport(b *testing.B) {
	for _, n := range []int{5, 50, 500, 2000} {
		in := benchReportInput(n)
		b.Run(fmt.Sprintf("observations=%d", n), func(b *testing.B) {
			for range b.N {
				BuildReport(in)
			}
		})
	}
}
