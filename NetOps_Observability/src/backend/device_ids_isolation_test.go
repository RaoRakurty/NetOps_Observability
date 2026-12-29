// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"testing"

	"netops/backend/models"
)

// §3a: the names of a case are joined to the inventory of the tenant that owns the case. The
// same name in another tenant is another device, and is never read.
func TestCaseDeviceIDsAreTheOwnersOnly(t *testing.T) {
	_, s := newTestServerState(t)
	for _, d := range []models.Device{
		{ID: "edge-a", Name: "Edge-1", Address: "10.0.0.1", TenantID: "t_a"},
		{ID: "edge-b", Name: "Edge-1", Address: "10.0.0.1", TenantID: "t_b"},
		{ID: "only-b", Name: "Edge-2", Address: "10.0.0.2", TenantID: "t_b"},
	} {
		if err := s.discovery.Upsert(d); err != nil {
			t.Fatal(err)
		}
	}
	a, b := s.caseDeviceIDs(map[string]any{"tenant_id": "t_a"}), s.caseDeviceIDs(map[string]any{"tenant_id": "t_b"})
	if a["edge-1"] != "edge-a" || b["edge-1"] != "edge-b" {
		t.Errorf("Edge-1 is %q for t_a and %q for t_b", a["edge-1"], b["edge-1"])
	}
	for _, name := range []string{"edge-2", "only-b", "10.0.0.2", "edge-b"} {
		if id, ok := a[name]; ok {
			t.Errorf("t_a reads %q of t_b as %q", name, id)
		}
	}
}
