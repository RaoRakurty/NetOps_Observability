// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import "testing"

// "Scan now" runs the platform's own scan of the platform's ranges. A tenant
// administrator holds infrastructure write in their tenant and must still be
// refused (CLAUDE.md §3a.3); so must a tenant asking as another tenant.
func TestScanNowIsThePlatformAdministrators(t *testing.T) {
	srv, _ := newTestServerState(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Org scan"})
	if st != 201 {
		t.Fatalf("create org: %d %s", st, b)
	}
	st, b = do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Tenant scan", "org_id": idOf(t, b)})
	if st != 201 {
		t.Fatalf("create tenant: %d %s", st, b)
	}
	tenant := idOf(t, b)
	if st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
		"username": "scan-admin", "password": "Passw0rd!2345", "role": "admin", "tenant_id": tenant,
	}); st != 201 {
		t.Fatalf("create user: %d %s", st, b)
	}
	tenantAdmin := login(t, srv, "scan-admin", "Passw0rd!2345").Token

	for _, path := range []string{"/api/discovery/refresh", "/api/discovery/refresh?as_tenant=global"} {
		if st, b := do(t, srv, "POST", path, tenantAdmin, nil); st != 403 {
			t.Errorf("tenant administrator %s: %d %s, want 403", path, st, b)
		}
	}
	if st, b := do(t, srv, "POST", "/api/discovery/refresh", admin, nil); st != 202 {
		t.Fatalf("platform administrator: %d %s, want 202", st, b)
	}
}
