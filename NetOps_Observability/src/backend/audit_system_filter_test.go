// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// audit_system_filter_test.go — ?system=hide: the Audit Log page shows people,
// the trail stays complete (owner 2026-10-18, 2026-12-13). On the lab 31,590 of
// 31,640 rows a day were the alert service calling the API, so the page's newest
// 300 rows were fourteen minutes of nothing else.

import (
	"net/http"
	"testing"
	"time"

	"netops/backend/internal/audit"
)

// systemFilterRows: two deliveries newer than everything, then what must show.
func systemFilterRows(tenant string) []AuditEvent {
	now := time.Now().UTC()
	const webhook = "/api/internal/vmalert/api/v2/alerts"
	return []AuditEvent{
		{ID: "sys-1", Time: now, Tenant: tenant, Method: "POST", Path: webhook, Status: 200, Decision: "allow"},
		{ID: "sys-2", Time: now.Add(-time.Second), Tenant: tenant, Method: "POST", Path: webhook, Status: 200, Decision: "allow"},
		{ID: "refused", Time: now.Add(-2 * time.Second), Tenant: tenant, Method: "POST", Path: webhook, Status: 401, Decision: "deny"},
		{ID: "person", Time: now.Add(-3 * time.Second), Tenant: tenant, Actor: "u_1", Method: "PUT", Path: "/api/roles/noc", Status: 200, Decision: "allow"},
		{ID: "lookalike", Time: now.Add(-4 * time.Second), Tenant: tenant, Actor: "u_1", Method: "POST", Path: "/api/internalized/x", Status: 200, Decision: "allow"},
	}
}

// checkSystemFilter runs the same expectations against either backend.
func checkSystemFilter(t *testing.T, repo audit.Repo, tenant string) {
	t.Helper()
	for _, e := range systemFilterRows(tenant) {
		if err := repo.RecordStrict(e); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(scope string, q auditQuery) string {
		t.Helper()
		got, err := repo.List(scope, false, q)
		if err != nil {
			t.Fatal(err)
		}
		out := ""
		for _, e := range got {
			out += e.ID + " "
		}
		return out
	}
	if got := ids(tenant, auditQuery{Limit: 100, HideSystem: true}); got != "refused person lookalike " {
		t.Errorf("hidden view: %q", got)
	}
	if n := repo.Count(tenant, false, auditQuery{HideSystem: true}); n != 3 {
		t.Errorf("the total must match the view: %d", n)
	}
	// Filtered before the limit, or a page is full of deliveries again.
	if got := ids(tenant, auditQuery{Limit: 1, HideSystem: true}); got != "refused " {
		t.Errorf("limit applied before the filter: %q", got)
	}
	if got := ids(tenant, auditQuery{Limit: 100}); got != "sys-1 sys-2 refused person lookalike " {
		t.Errorf("the trail itself must stay complete: %q", got)
	}
	if got := ids("another-tenant", auditQuery{Limit: 100, HideSystem: true}); got != "" {
		t.Errorf("CROSS-TENANT LEAK: %q", got)
	}
}

func TestAuditSystemFilterFileStore(t *testing.T) {
	_, s := newTestServerState(t)
	checkSystemFilter(t, s.audit, "system-filter-test")
}

func TestPgAuditSystemFilter(t *testing.T) {
	_, repo := auditRetentionFixture(t)
	checkSystemFilter(t, repo, auditRetentionTenant)
}

func TestAuditSystemParameterIsClosed(t *testing.T) {
	srv := newTestServer(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	for q, want := range map[string]int{"hide": http.StatusOK, "show": http.StatusOK, "": http.StatusOK, "yes": http.StatusBadRequest} {
		if st, b := do(t, srv, "GET", "/api/audit?system="+q, admin, nil); st != want {
			t.Errorf("system=%q: %d %s", q, st, b)
		}
	}
}
