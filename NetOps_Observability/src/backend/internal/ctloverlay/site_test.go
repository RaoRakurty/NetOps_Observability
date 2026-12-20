// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ctloverlay

import (
	"context"
	"testing"
	"time"

	"netops/backend/nms"
	"netops/backend/topology"
)

// sited is a BFD row as vManage reports it: the site-id is the FAR end's.
func sited(local, peer, remoteSite string) nms.StateRecord {
	r := bfdRec(local, "mpls", peer, "mpls", "up", time.Minute)
	r.SiteID = remoteSite
	return r
}

// The lab, 2026-12-20: hub vEdge-100 (site 100), spokes vEdge-20 (20),
// cEDGE-40/60/80/81 (40/60/80/81) and the vEdge-51/52 pair (both 50), each
// read from the device's own `system site-id`. Before the fix every spoke
// read "Site 100" and the hub "Site 20": the remote site-id of a session row
// was stamped on the reporting device.
func TestSessionSiteIDsBelongToThePeer(t *testing.T) {
	site := map[string]string{
		"10.255.255.100": "100", "10.255.255.20": "20", "10.255.255.40": "40", "10.255.255.60": "60",
		"10.255.255.80": "80", "10.255.255.81": "81", "10.255.255.51": "50", "10.255.255.52": "50",
	}
	dev := map[string]string{}
	devTenant := map[string]string{}
	for sys := range site {
		dev[sys] = "dev-" + sys
		devTenant["dev-"+sys] = "t_w"
	}
	hub := "10.255.255.100"
	var recs []nms.StateRecord
	for sys := range site {
		if sys == hub {
			continue
		}
		recs = append(recs, sited(sys, hub, site[hub]), sited(hub, sys, site[sys]))
	}
	recs = append(recs, sited("10.255.255.51", "10.255.255.52", "50"), sited("10.255.255.52", "10.255.255.51", "50"))

	st := fakeSessions{ints: []nms.Integration{{ID: "nmsi-1", Tenant: "t_w"}}, recs: map[string][]nms.StateRecord{"t_w": recs}}
	facts, _, err := Facts(context.Background(), st, tenantResolver{"t_w": dev}, t4now)
	if err != nil {
		t.Fatal(err)
	}
	for id, f := range facts {
		if f.SiteID != "" {
			t.Errorf("%s: a session row never names the reporting device's own site, got %q", id, f.SiteID)
		}
		for _, p := range f.Peers {
			if want := site[p.SystemIP]; p.SiteID != want {
				t.Errorf("%s → peer %s: site %q, want %q", id, p.SystemIP, p.SiteID, want)
			}
		}
	}
	out := topology.InferOverlay(topology.OverlayInput{DevTenant: devTenant, Facts: facts, DrawAllPairs: true})
	for sys, want := range site {
		if got := out.DeviceSites[dev[sys]]; got != want {
			t.Errorf("%s: resolved site %q, want %q", sys, got, want)
		}
	}
	if out.DeviceSites[dev["10.255.255.51"]] != out.DeviceSites[dev["10.255.255.52"]] {
		t.Error("the HA pair must share one site")
	}
}

// A device's own rows never decide its site; rows that disagree about a peer
// claim nothing; a blank site-id claims nothing.
func TestSessionSiteIDsMissingOrContradictory(t *testing.T) {
	a, b, c := "10.0.0.1", "10.0.0.2", "10.0.0.3"
	dev := map[string]string{a: "A", b: "B", c: "C"}
	recs := []nms.StateRecord{
		sited(a, b, "7"),
		func() nms.StateRecord {
			r := bfdRec(a, "biz-internet", b, "biz-internet", "up", time.Minute)
			r.SiteID = "8"
			return r
		}(),
		sited(a, c, " "),
	}
	st := fakeSessions{ints: []nms.Integration{{ID: "nmsi-1", Tenant: "t_w"}}, recs: map[string][]nms.StateRecord{"t_w": recs}}
	facts, _, err := Facts(context.Background(), st, tenantResolver{"t_w": dev}, t4now)
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range facts["A"].Peers {
		if p.SiteID != "" {
			t.Errorf("peer %s: contradictory or blank rows must claim no site, got %q", p.SystemIP, p.SiteID)
		}
	}
	if facts["A"].SiteID != "" {
		t.Errorf("A reported every row, yet only its peers can say its site: got %q", facts["A"].SiteID)
	}
	out := topology.InferOverlay(topology.OverlayInput{DevTenant: map[string]string{"A": "t_w", "B": "t_w", "C": "t_w"}, Facts: facts, DrawAllPairs: true})
	for _, d := range []string{"A", "B", "C"} {
		if s := out.DeviceSites[d]; s != "" {
			t.Errorf("%s: no consistent report, site must stay unknown, got %q", d, s)
		}
	}
}
