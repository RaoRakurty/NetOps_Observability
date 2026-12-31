// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"netops/backend/collectors"
	"netops/backend/internal/depfacts"
	"netops/backend/internal/discovery"
	"netops/backend/models"
	"netops/backend/topology"
)

// Two tenants with the same system addresses, transports and tunnel, read over SNMP.
// Each one's state, names and memory of a lost tunnel stay its own (§3a).
func TestDependencyFactsKeepTenantsApart(t *testing.T) {
	const tunnel = "10.0.0.1/net-one|10.0.0.2/net-one"
	now := time.Now().UTC()
	d := discovery.NewDiscoveryAggregator()
	tenants := map[string]string{"a1": "acme", "a2": "acme", "g1": "globex", "g2": "globex"}
	for id, tenant := range tenants {
		d.Upsert(models.Device{ID: id, Name: id, TenantID: tenant, Labels: map[string]string{"site": tenant + "-site"}})
	}
	s := &server{discovery: d}
	// see stores what the edges answered: each edge's session with the other one.
	see := func(up map[string]int, listed bool) {
		t.Helper()
		facts := map[string]collectors.OverlayDeviceFacts{}
		for id, tenant := range tenants {
			own, far := "10.0.0.1", "10.0.0.2"
			if id[1] == '2' {
				own, far = far, own
			}
			f := collectors.OverlayDeviceFacts{DeviceID: id, SystemIP: own, SessionsAt: now, ControlAt: now, DetailRead: true,
				Control: []collectors.OverlayControl{{SystemIP: "10.0.9.9", Role: "vsmart", Color: "net-one", Up: up[tenant] == 1}}}
			if listed {
				f.Peers = []collectors.OverlayPeer{{SystemIP: far, ColorPairs: []collectors.OverlayColorPairs{
					{LocalColor: "net-one", RemoteColor: "net-one", Sessions: 1, Up: up[tenant]}}}}
			}
			facts[id] = f
		}
		res := topology.OverlayResult{DeviceSites: map[string]string{}, SystemIPs: map[string]map[string]string{
			"acme": {"10.0.0.1": "a1", "10.0.0.2": "a2"}, "globex": {"10.0.0.1": "g1", "10.0.0.2": "g2"}}}
		snap, _ := newSDWANOverlaySnapshot(now, res, facts, tenants)
		s.sdwanOverlay.Store(snap)
	}
	dir := t.TempDir()
	read := func() map[string][]depfacts.Fact {
		t.Helper()
		s.writeDependencyFacts(context.Background(), dir)
		raw, err := os.ReadFile(filepath.Join(dir, "dependency_facts.json"))
		if err != nil {
			t.Fatal(err)
		}
		var f dependencyFactsFile
		if err := json.Unmarshal(raw, &f); err != nil {
			t.Fatal(err)
		}
		out := map[string][]depfacts.Fact{}
		for _, x := range f.Facts {
			out[x.TenantID] = append(out[x.TenantID], x)
		}
		return out
	}
	want := func(tenant, p, state, seen string) []depfacts.Fact {
		var out []depfacts.Fact
		if state != "" {
			f := depfacts.Fact{TenantID: tenant, Fact: depfacts.FactTunnel, Tunnel: tunnel, State: state, LastSeen: seen}
			if state == depfacts.StateUp {
				f.At = now.UTC().Format(time.RFC3339)
			}
			out = append(out, f)
		}
		session, read := depfacts.StateUp, now.UTC().Format(time.RFC3339)
		if state == depfacts.StateDown {
			session, read = depfacts.StateDown, ""
		}
		for _, id := range []string{p + "1", p + "2"} {
			out = append(out, depfacts.Fact{TenantID: tenant, Fact: depfacts.FactSession, Device: id, Controller: "10.0.9.9", Transport: "net-one", State: session, At: read})
		}
		return append(out,
			depfacts.Fact{TenantID: tenant, Fact: depfacts.FactPlace, Device: p + "1", Site: tenant + "-site"},
			depfacts.Fact{TenantID: tenant, Fact: depfacts.FactPlace, Device: p + "2", Site: tenant + "-site"},
			depfacts.Fact{TenantID: tenant, Fact: depfacts.FactName, Device: p + "1", Also: "10.0.0.1"},
			depfacts.Fact{TenantID: tenant, Fact: depfacts.FactName, Device: p + "2", Also: "10.0.0.2"})
	}

	s.writeDependencyFacts(context.Background(), dir)
	if _, err := os.Stat(filepath.Join(dir, "dependency_facts.json")); err == nil {
		t.Fatal("a file was written before any edge was read")
	}
	see(map[string]int{"acme": 1, "globex": 0}, true)
	got := read()
	if w := want("acme", "a", depfacts.StateUp, ""); !reflect.DeepEqual(got["acme"], w) {
		t.Errorf("acme:\n got %+v\nwant %+v", got["acme"], w)
	}
	if w := want("globex", "g", depfacts.StateDown, ""); !reflect.DeepEqual(got["globex"], w) {
		t.Errorf("globex:\n got %+v\nwant %+v", got["globex"], w)
	}

	// Every edge drops the tunnel from its list. Only the tenant that lost it remembers it.
	see(map[string]int{"acme": 1, "globex": 0}, false)
	got = read()
	if w := want("acme", "a", "", ""); !reflect.DeepEqual(got["acme"], w) {
		t.Errorf("acme was given a tunnel it did not lose:\n got %+v\nwant %+v", got["acme"], w)
	}
	if w := want("globex", "g", depfacts.StateDown, now.Truncate(time.Second).Format(time.RFC3339)); !reflect.DeepEqual(got["globex"], w) {
		t.Errorf("globex:\n got %+v\nwant %+v", got["globex"], w)
	}

	// An unreadable file costs the memory and nothing else.
	if err := os.WriteFile(filepath.Join(dir, "dependency_facts.json"), []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, f := range read()["globex"] {
		if f.Fact == depfacts.FactTunnel {
			t.Errorf("a tunnel came from an unreadable file: %+v", f)
		}
	}
}
