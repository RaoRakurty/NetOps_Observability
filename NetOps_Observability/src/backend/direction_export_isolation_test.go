// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// direction_export_isolation_test.go — §3a for the two files that give the correlation
// engine a direction. Both hold every tenant's rows, and tenants reuse private addresses
// and device names, so each row must name its owner. The engine's half of the rule is
// src/correlation/test_direction_tenant_isolation.py.

import (
	"encoding/json"
	"testing"

	"netops/backend/collectors"
	"netops/backend/models"
)

func TestProbePathExportNamesTheOwner(t *testing.T) {
	hops := []collectors.Hop{{TTL: 1, IP: "10.0.0.1"}, {TTL: 2}, {TTL: 3, IP: "10.0.0.2"}}
	paths := []collectors.PathResult{
		{TenantID: "acme", Hops: hops},
		{TenantID: " Globex ", Hops: hops},
		{Hops: hops}, // the install-time target list
		{TenantID: "acme", Hops: hops[:2]},
	}
	for _, c := range []struct{ installTenant, want string }{
		{"", `[{"tenant_id":"acme","hops":["10.0.0.1","10.0.0.2"]},{"tenant_id":"globex","hops":["10.0.0.1","10.0.0.2"]},{"tenant_id":"","hops":["10.0.0.1","10.0.0.2"]}]`},
		{"acme", `[{"tenant_id":"acme","hops":["10.0.0.1","10.0.0.2"]},{"tenant_id":"globex","hops":["10.0.0.1","10.0.0.2"]},{"tenant_id":"acme","hops":["10.0.0.1","10.0.0.2"]}]`},
	} {
		t.Setenv("PATH_GRAPH_TENANT", c.installTenant)
		got, err := json.Marshal(probePathExports(paths))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != c.want {
			t.Errorf("PATH_GRAPH_TENANT=%q:\n got %s\nwant %s", c.installTenant, got, c.want)
		}
	}
}

func TestRoutingPairExportNamesTheOwnerOfBothDevices(t *testing.T) {
	devices := []models.Device{
		{ID: "a1", Name: "acme-core", TenantID: "acme"}, {ID: "a2", TenantID: "Acme"},
		{ID: "g1", TenantID: "globex"}, {ID: "p1"}, {ID: "p2"},
		{ID: "core", TenantID: "acme"}, {ID: "core", TenantID: "globex"}, {ID: "core", TenantID: "acme"},
		{ID: "shared", Name: "own-name", TenantID: "globex"}, {ID: "shared", TenantID: "acme"}, {ID: "shared", Name: "own-name-2", TenantID: "globex"},
	}
	for _, c := range []struct{ from, to, owner, why string }{
		{"a1", "a2", "acme", "one tenant owns both"},
		{"acme-core", "a2", "acme", "by name, as the BGP-LS export writes it"},
		{"p1", "p2", "", "both are the platform's"},
		{"a1", "g1", "", "two owners"},
		{"a1", "p1", "", "a tenant's and the platform's"},
		{"a1", "nowhere", "", "one is not in the inventory"},
		{"nowhere", "nobody", "", "neither is in the inventory"},
		{"core", "a2", "", "two tenants use the name core"},
		{"own-name-2", "g1", "globex", "an ambiguous id does not hide the device's own name"},
	} {
		got := routingPairExports([]collectors.RoutingPair{{From: c.from, To: c.to}}, devices)
		if len(got) != 1 || got[0].TenantID != c.owner || got[0].From != c.from || got[0].To != c.to {
			t.Errorf("%s -> %s (%s): got %+v, want owner %q", c.from, c.to, c.why, got, c.owner)
		}
	}
}

// No LSDB must stay an empty list, never null: the engine reads a list.
func TestRoutingPairExportShape(t *testing.T) {
	got, err := json.Marshal(routingPairExports(nil, nil))
	if err != nil || string(got) != "[]" {
		t.Fatalf("got %s (%v), want []", got, err)
	}
	got, err = json.Marshal(routingPairExports([]collectors.RoutingPair{{From: "a", To: "b"}}, nil))
	if err != nil || string(got) != `[{"tenant_id":"","from":"a","to":"b"}]` {
		t.Fatalf("got %s (%v)", got, err)
	}
}
