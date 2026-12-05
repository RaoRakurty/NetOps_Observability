// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// security_notify_acker_gate_test.go — the USERNAME GATE on security
// notification acknowledgements (owner decision 2026-12-03, the same rule as
// the Security Overview): through the real router, auth middleware and
// s.secNotifyAuthz,
//
//   - an operator reads "a user" for every acknowledger;
//   - the tenant's administrator reads the name of an acknowledger from its
//     own workspace, and "a user" for an account of another workspace (the
//     platform owner's) — never resolved across tenants;
//   - no caller ever receives a raw principal id, on the list, the single read
//     or the ack answer.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/secnotify"
)

func TestSecurityNotifyAcknowledgerFollowsTheUsernameGate(t *testing.T) {
	srv, s := newTestServerState(t)
	call := func(method, path, token string, body any) (int, []byte) { return do(t, srv, method, path, token, body) }
	loginAs := func(user string) string { return login(t, srv, user, "Passw0rd!2345").Token }
	admin := loginAs("admin")

	st, body := call("POST", "/api/orgs", admin, map[string]any{"name": "Acker Org"})
	if st != 201 {
		t.Fatalf("org: %d %s", st, body)
	}
	orgID := idOf(t, body)
	st, body = call("POST", "/api/tenants", admin, map[string]any{"name": "Acker Tenant", "org_id": orgID})
	if st != 201 {
		t.Fatalf("tenant: %d %s", st, body)
	}
	tenantID := idOf(t, body)
	ids := map[string]string{}
	for _, u := range []struct{ name, role string }{{"acker-admin", RoleOrgAdmin}, {"acker-operator", RoleOperator}} {
		st, body := call("POST", "/api/users", admin, map[string]any{
			"username": u.name, "password": "Passw0rd!2345", "role": u.role, "tenant_id": tenantID})
		if st != 201 {
			t.Fatalf("user %s: %d %s", u.name, st, body)
		}
		ids[u.name] = idOf(t, body)
	}
	if st, b := call("PATCH", "/api/users/"+ids["acker-admin"], admin, map[string]any{"display_name": "Ann Acker"}); st != 200 {
		t.Fatalf("display name: %d %s", st, b)
	}
	tenantAdmin, operator := loginAs("acker-admin"), loginAs("acker-operator")

	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	n, err := secnotify.New(secnotify.Deps{
		Store: secnotify.NewMemStore(), Delivery: newSecNotifyDelivery(s, (&snProbe{}).build, nil),
		Tenants: func() []string { return []string{tenantID} },
		Redact:  ai.RedactUsernames, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	api, err := secnotify.NewAPI(secnotify.APIDeps{Notifier: n, Authz: s.secNotifyAuthz, ActorName: s.secNotifyActorName,
		WriteJSON: writeJSON, WriteError: writeError})
	if err != nil {
		t.Fatal(err)
	}
	s.secNotify, s.secNotifyAPI = n, api
	for _, sub := range []string{"edge-1|telnet", "edge-2|telnet"} {
		if err := n.Observe(context.Background(), secnotify.Observation{Tenant: tenantID, Type: "telnet_enabled", Subject: sub, DeviceID: strings.Split(sub, "|")[0]}); err != nil {
			t.Fatal(err)
		}
	}
	byAdmin := secnotify.EpisodeID(tenantID, "telnet_enabled", "edge-1|telnet")
	byOwner := secnotify.EpisodeID(tenantID, "telnet_enabled", "edge-2|telnet")

	ack := func(token, id string) secnotify.Episode {
		t.Helper()
		st, body := call("POST", "/api/security/notifications/episodes/"+id+"/ack", token, map[string]any{"note": "on it"})
		if st != 200 {
			t.Fatalf("ack %s: %d %s", id, st, body)
		}
		var ep secnotify.Episode
		if err := json.Unmarshal(body, &ep); err != nil {
			t.Fatal(err)
		}
		return ep
	}
	if ep := ack(tenantAdmin, byAdmin); ep.AckedBy != "Ann Acker" {
		t.Fatalf("the tenant admin's own ack answer = %q, want the name", ep.AckedBy)
	}
	// The platform owner acknowledges from its cross view: its account is not
	// the tenant's, so the tenant never resolves it.
	ack(admin, byOwner)

	list := func(token string) ([]secnotify.Episode, string) {
		t.Helper()
		st, body := call("GET", "/api/security/notifications/episodes", token, nil)
		if st != 200 {
			t.Fatalf("list: %d %s", st, body)
		}
		var out struct {
			Episodes []secnotify.Episode `json:"episodes"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.Episodes, string(body)
	}
	ackers := func(eps []secnotify.Episode) map[string]string {
		m := map[string]string{}
		for _, e := range eps {
			m[e.ID] = e.AckedBy
		}
		return m
	}
	rawIDs := []string{ids["acker-admin"], ids["acker-operator"], `"acker-admin"`}
	if u, ok := s.users.Get("admin"); ok && strings.HasPrefix(u.ID, "u_") {
		rawIDs = append(rawIDs, u.ID)
	}

	// Operator: behind the gate — "a user" for both, and no name or id anywhere.
	eps, raw := list(operator)
	if got := ackers(eps); got[byAdmin] != secnotify.MaskedActor || got[byOwner] != secnotify.MaskedActor {
		t.Fatalf("operator reads %v, want %q for both", got, secnotify.MaskedActor)
	}
	for _, leak := range append(rawIDs, "Ann Acker") {
		if strings.Contains(raw, leak) {
			t.Fatalf("operator's answer carries %q:\n%s", leak, raw)
		}
	}
	if st, body := call("GET", "/api/security/notifications/episodes/"+byAdmin, operator, nil); st != 200 || !strings.Contains(string(body), `"acked_by":"a user"`) {
		t.Fatalf("operator single read: %d %s", st, body)
	}

	// Tenant admin: its own colleague by name; the platform owner's account
	// stays "a user" (cross-tenant never resolved); never a raw id.
	eps, raw = list(tenantAdmin)
	if got := ackers(eps); got[byAdmin] != "Ann Acker" || got[byOwner] != secnotify.MaskedActor {
		t.Fatalf("tenant admin reads %v", got)
	}
	for _, leak := range rawIDs {
		if strings.Contains(raw, leak) {
			t.Fatalf("tenant admin's answer carries the raw id %q:\n%s", leak, raw)
		}
	}
}
