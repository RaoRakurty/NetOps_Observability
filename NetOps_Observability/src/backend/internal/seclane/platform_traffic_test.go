// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package seclane

// Tracker 494: Correlix's own monitoring traffic is never scored as a scan.
//
// Measured on the lab (7 days to 2026-11-25): every one of 7,413
// flow-scan-fanout findings, plus the 3 flow-beaconing ones, was the platform
// itself. Two legs:
//   - OUTBOUND, src = the platform address (192.168.172.1): the SNMP discovery
//     sweep reached 246 hosts on udp/161 → "horizontal scan" (495 findings);
//   - RETURN, dst = the platform address: each device's SNMP / NETCONF replies,
//     syslog, traps and flow export go to the poller's ephemeral ports, ~900
//     distinct dst ports per device per window → "vertical scan" (6,918), and
//     the periodic syslog/flow export read as beaconing.
// The platform's addresses are configuration (CX_PLATFORM_ADDRESSES, the
// prober vantages), the same set the flows views classify as
// traffic_class=platform_monitoring — never a literal in code.

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/flownames"
	"netops/backend/internal/secbus"
)

const (
	platformAddr = "192.168.172.1" // the appliance's address as the devices see it
	edgeAddr     = "10.0.0.1"      // dev()'s management address = the flow sampler
)

// flowRow is one netops.flows row in the shape the flow source selects.
func flowRow(src, dst string, dstPort, proto int, at time.Time) map[string]any {
	return map[string]any{
		"ts_s":            at.UTC().Format(time.RFC3339),
		"sampler_address": edgeAddr,
		"src_addr":        src,
		"dst_addr":        dst,
		"dst_port":        float64(dstPort),
		"proto":           float64(proto),
		"bytes_scaled":    float64(120),
		"packets_scaled":  float64(1),
	}
}

// selfTraffic is the lab's shape, both legs: a 246-host udp/161 sweep FROM the
// platform, and 900 replies TO the platform's ephemeral ports.
func selfTraffic() []map[string]any {
	var rows []map[string]any
	at := fixedNow.Add(-30 * time.Minute)
	for i := 1; i <= 246; i++ {
		rows = append(rows, flowRow(platformAddr, fmt.Sprintf("192.168.222.%d", i), 161, 17, at))
	}
	for p := 0; p < 900; p++ {
		rows = append(rows, flowRow(edgeAddr, platformAddr, 32768+p, 17, at.Add(time.Duration(p)*time.Second)))
	}
	return rows
}

// realScan is a third party sweeping 150 hosts on tcp/22 — a real T1046.
func realScan() []map[string]any {
	var rows []map[string]any
	at := fixedNow.Add(-20 * time.Minute)
	for i := 1; i <= 150; i++ {
		rows = append(rows, flowRow("10.9.9.9", fmt.Sprintf("10.20.0.%d", i), 22, 6, at))
	}
	return rows
}

// fakeFlowCH stands in for ClickHouse: it records the SQL and returns the rows
// the query would return. It honours the platform exclusion with the SAME
// predicate ClickHouse evaluates (PlatformAddrs.Contains on src OR dst — the
// semantics flownames' own tests pin for SQLCond), and ONLY when the query
// carries that exact clause, so a source that forgets the clause gets the
// platform's rows back and the test fails.
type fakeFlowCH struct {
	rows     []map[string]any
	platform flownames.PlatformAddrs
	sql      []string
}

func (f *fakeFlowCH) query(_ context.Context, _ string, sql string) ([]map[string]any, error) {
	f.sql = append(f.sql, sql)
	if !strings.Contains(sql, "FROM netops.flows") {
		return nil, nil
	}
	cond := f.platform.SQLCond()
	if cond == "" || !strings.Contains(sql, "AND NOT "+cond) {
		return f.rows, nil
	}
	out := make([]map[string]any, 0, len(f.rows))
	for _, r := range f.rows {
		if f.platform.Contains(str(r, "src_addr")) || f.platform.Contains(str(r, "dst_addr")) {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// flowFindings runs one acme scan and returns the flow rule ids it published.
func flowFindings(t *testing.T, rows []map[string]any, platform *flownames.PlatformAddrs) ([]string, *fakeFlowCH, *laneFixture) {
	t.Helper()
	ch := &fakeFlowCH{rows: rows}
	if platform != nil {
		ch.platform = *platform
	}
	fx := newFixture(t, func(d *Deps) {
		d.CHQuery = ch.query
		if platform != nil {
			p := *platform
			d.PlatformAddrs = func() flownames.PlatformAddrs { return p }
		}
	})
	fx.devices["acme"] = []Device{dev("acme-edge", "acme")}
	fx.lane.ScanTenant(context.Background(), "acme", "manual")
	var ids []string
	for _, r := range fx.pub.on(secbus.TopicSecurityEvidence) {
		ev, ok := r.Value.(secbus.EvidenceEvent)
		if !ok {
			continue
		}
		if id, _ := ev.Attrs["raw_rule_id"].(string); strings.HasPrefix(id, "flow-") {
			ids = append(ids, id+" "+ev.NativeID)
		}
	}
	return ids, ch, fx
}

func platformSet() *flownames.PlatformAddrs {
	p := flownames.ParsePlatformAddrs(platformAddr, "")
	return &p
}

func TestPlatformMonitoringTrafficIsNeverAScan(t *testing.T) {
	ids, ch, _ := flowFindings(t, selfTraffic(), platformSet())
	if len(ids) != 0 {
		t.Fatalf("Correlix's own polls and the devices' replies were scored as threats: %v", ids)
	}
	var flowSQL string
	for _, s := range ch.sql {
		if strings.Contains(s, "FROM netops.flows") {
			flowSQL = s
		}
	}
	want := "AND NOT (src_addr IN ('192.168.172.1') OR dst_addr IN ('192.168.172.1'))"
	if !strings.Contains(flowSQL, want) {
		t.Fatalf("the flow read does not exclude platform traffic in BOTH directions:\n%s", flowSQL)
	}
}

func TestARealScanFromAnotherSourceIsStillDetected(t *testing.T) {
	rows := append(selfTraffic(), realScan()...)
	ids, _, _ := flowFindings(t, rows, platformSet())
	if len(ids) != 1 || !strings.HasPrefix(ids[0], "flow-scan-fanout ") || !strings.Contains(ids[0], "10.9.9.9") {
		t.Fatalf("want exactly the third party's scan, got %v", ids)
	}
}

// Regression witness: with no platform address configured the lab's own
// traffic trips the scan rule in both directions — the 2026-11-25 finding.
func TestWithoutPlatformAddressesSelfTrafficReadsAsScanning(t *testing.T) {
	ids, _, fx := flowFindings(t, selfTraffic(), nil)
	var fromPlatform, toPlatform bool
	for _, id := range ids {
		if strings.HasPrefix(id, "flow-scan-fanout ") && strings.Contains(id, platformAddr) {
			fromPlatform = true // horizontal: the sweep
		}
		if strings.HasPrefix(id, "flow-scan-fanout ") && strings.Contains(id, edgeAddr) {
			toPlatform = true // vertical: replies to the poller's ephemeral ports
		}
	}
	if !fromPlatform || !toPlatform {
		t.Fatalf("expected the pre-fix shape (both legs scored), got %v", ids)
	}
	said := false
	for _, w := range fx.warns {
		if strings.Contains(w, "no platform address is known") {
			said = true
		}
	}
	if !said {
		t.Fatalf("an unconfigured platform address must be said at construction, warns=%v", fx.warns)
	}
}

func TestAnEmptyPlatformSetExcludesNothing(t *testing.T) {
	empty := flownames.ParsePlatformAddrs("", "")
	ids, ch, _ := flowFindings(t, realScan(), &empty)
	for _, s := range ch.sql {
		if strings.Contains(s, "FROM netops.flows") && strings.Contains(s, "AND NOT") {
			t.Fatalf("an empty platform set must add no clause:\n%s", s)
		}
	}
	if len(ids) != 1 {
		t.Fatalf("the real scan must still be detected, got %v", ids)
	}
}
