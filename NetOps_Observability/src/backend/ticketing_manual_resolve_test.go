// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"strings"
	"testing"

	"netops/backend/internal/ticketing"
)

// POST /api/tickets/links/resolve (governance policy 1, P1-3) through the real
// router and auth: a person resolves their own tenant's ticket with a reason;
// another tenant's ticket is a 404 and is never touched; as_tenant does not
// reach it; a read-only user is refused; the person comes from the token.
func TestTicketManualResolve_TenantIsolation(t *testing.T) {
	srv, s, fix := setupTicketingTenants(t)
	a, b := fix["A"], fix["B"]
	ctx := context.Background()
	for _, l := range []ticketing.Link{
		{TenantID: a.tenantID, CorrObjectID: tktLinksCorrA1, ExternalSystem: "pagerduty", Status: "open", TicketNumber: "corrA1", SysID: "dkA1"},
		{TenantID: a.tenantID, CorrObjectID: tktLinksCorrA2, ExternalSystem: "servicenow", Status: "resolved", TicketNumber: "INC2", SysID: "sysA2"},
		{TenantID: b.tenantID, CorrObjectID: tktLinksCorrB1, ExternalSystem: "pagerduty", Status: "open", TicketNumber: "corrB1", SysID: "dkB1"},
	} {
		if err := s.ticketing.PutLink(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	body := func(corr, system, reason, verification string) map[string]any {
		return map[string]any{"corr_object_id": corr, "external_system": system, "reason": reason, "verification": verification}
	}
	const path = "/api/tickets/links/resolve"

	// Cross-tenant: 404, nothing queued, nothing written for B.
	for _, p := range []string{path, path + "?as_tenant=" + b.tenantID} {
		if st, out := do(t, srv, "POST", p, a.token, body(tktLinksCorrB1, "pagerduty", "not mine", "not_verified")); st != 404 {
			t.Fatalf("A resolving B's page via %s: %d %s, want 404", p, st, out)
		}
	}
	items, _, err := s.ticketing.ListOutbox(ctx, b.tenantID, false, ticketing.MaxPage, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 0 {
		t.Fatalf("B's outbox gained %d items from A's request", len(items))
	}
	rows, _, _ := s.ticketing.ListAudit(ctx, b.tenantID, false, tktLinksCorrB1, ticketing.MaxPage, 0)
	if len(rows) != 0 {
		t.Fatalf("B's trail gained rows from A's request: %+v", rows)
	}

	// Validation.
	for _, c := range []struct {
		b    map[string]any
		want int
	}{
		{body(tktLinksCorrA1, "pagerduty", "", "not_verified"), 400},
		{body(tktLinksCorrA1, "pagerduty", "x", "fixed"), 400},
		{body(tktLinksCorrA1, "slack", "x", "not_verified"), 400},
		{body("not-a-uuid", "pagerduty", "x", "not_verified"), 400},
		{map[string]any{"corr_object_id": tktLinksCorrA1, "external_system": "pagerduty", "reason": "x", "verification": "not_verified", "actor": "user:someone-else"}, 400},
		{body(tktLinksCorrA2, "servicenow", "x", "not_verified"), 409}, // already resolved
	} {
		if st, out := do(t, srv, "POST", path, a.token, c.b); st != c.want {
			t.Errorf("%v: %d %s, want %d", c.b, st, out, c.want)
		}
	}
	if st, _ := do(t, srv, "GET", path, a.token, nil); st != 405 {
		t.Errorf("GET: %d, want 405", st)
	}

	// Own tenant: accepted, queued once, audited in the caller's name.
	st, out := do(t, srv, "POST", path, a.token, body(tktLinksCorrA1, "pagerduty", "ISP confirmed the repair", "service_restored"))
	if st != 202 {
		t.Fatalf("own resolve: %d %s", st, out)
	}
	if st, out := do(t, srv, "POST", path, a.token, body(tktLinksCorrA1, "pagerduty", "again", "service_restored")); st != 202 || string(out) == "" {
		t.Fatalf("repeat: %d %s", st, out)
	}
	items, _, err = s.ticketing.ListOutbox(ctx, a.tenantID, false, ticketing.MaxPage, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Payload["resolution_basis"] != "operator" {
		t.Fatalf("want exactly one operator resolve: %+v", items)
	}
	actor, _ := items[0].Payload["actor"].(string)
	if !strings.HasPrefix(actor, "user:") || actor == "user:" || actor == "user:someone-else" {
		t.Fatalf("the person must come from the token: %q", actor)
	}
	rows, _, _ = s.ticketing.ListAudit(ctx, a.tenantID, false, tktLinksCorrA1, ticketing.MaxPage, 0)
	if len(rows) != 2 {
		t.Fatalf("want the request and its repeat in the trail: %+v", rows)
	}
	for _, e := range rows {
		if e.Actor != actor || e.Actor == "system" || e.Basis != "operator" || e.Reason == "" || e.Action != ticketing.AuditActionResolveRequested {
			t.Errorf("trail row must name the person, basis and reason: %+v", e)
		}
	}
}

// A read-only person cannot resolve.
func TestTicketManualResolve_NeedsWrite(t *testing.T) {
	srv, s, fix := setupTicketingTenants(t)
	a := fix["A"]
	if err := s.ticketing.PutLink(context.Background(), ticketing.Link{TenantID: a.tenantID, CorrObjectID: tktLinksCorrA1,
		ExternalSystem: "pagerduty", Status: "open", SysID: "dkA1"}); err != nil {
		t.Fatal(err)
	}
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	if st, b := do(t, srv, "POST", "/api/users", admin, map[string]any{
		"username": "ro-A", "password": "Passw0rd!2345", "role": "viewer", "tenant_id": a.tenantID,
	}); st != 201 {
		t.Fatalf("create viewer: %d %s", st, b)
	}
	ro := login(t, srv, "ro-A", "Passw0rd!2345").Token
	st, out := do(t, srv, "POST", "/api/tickets/links/resolve", ro, map[string]any{
		"corr_object_id": tktLinksCorrA1, "external_system": "pagerduty", "reason": "x", "verification": "not_verified"})
	if st != 403 {
		t.Fatalf("viewer resolve: %d %s, want 403", st, out)
	}
	items, _, _ := s.ticketing.ListOutbox(context.Background(), a.tenantID, false, ticketing.MaxPage, 0)
	if len(items) != 0 {
		t.Fatalf("a refused request queued %d items", len(items))
	}
}
