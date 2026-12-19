// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"testing"

	"netops/backend/models"
)

// The detail panels name the person behind a triage step. §3a: a name never
// crosses a tenant, the platform owner's account is not a tenant's to read, and
// a role behind the username gate learns only its own name.
func TestEpisodePeopleStayInsideTheTenant(t *testing.T) {
	srv, s := newTestServerState(t)
	store, _ := newEpisodeStore(t)
	s.alertEpisodes = store
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	type person struct{ id, token string }
	people := map[string]person{}
	tenants := map[string]string{}
	for _, n := range []string{"a", "b"} {
		st, b := do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "People " + n})
		if st != 201 {
			t.Fatalf("tenant: %d %s", st, b)
		}
		tenants[n] = idOf(t, b)
		for _, role := range []string{"admin", "operator"} {
			u := "people-" + n + "-" + role
			id := createUserID(t, srv, admin, map[string]any{"username": u, "password": "Passw0rd!2345", "role": role, "tenant_id": tenants[n]})
			people[n+role] = person{id, login(t, srv, u, "Passw0rd!2345").Token}
		}
		s.discovery.Upsert(models.Device{ID: "dev-" + n, Name: "dev-" + n, TenantID: tenants[n]})
		s.observeAlertTransition(models.Alert{Rule: "HighCPU", Severity: "critical", DeviceID: "dev-" + n, Summary: "cpu"}, true)
	}
	read := func(token string) (map[string]string, []AlertEpisode) {
		t.Helper()
		st, b := do(t, srv, "GET", "/api/alerts/episodes", token, nil)
		var out struct {
			People   map[string]string `json:"people"`
			Episodes []AlertEpisode    `json:"episodes"`
		}
		if err := json.Unmarshal(b, &out); st != 200 || err != nil {
			t.Fatalf("list: %d %v %s", st, err, b)
		}
		return out.People, out.Episodes
	}
	_, eps := read(people["aoperator"].token)
	if len(eps) != 1 {
		t.Fatalf("tenant a sees %d episodes, want its own 1", len(eps))
	}
	base := "/api/alerts/episodes/" + eps[0].ID
	st, b := do(t, srv, "POST", base+"/ack", people["aoperator"].token, map[string]any{"acknowledged": true})
	var acked struct {
		AcknowledgedBy string            `json:"acknowledged_by"`
		People         map[string]string `json:"people"`
	}
	if err := json.Unmarshal(b, &acked); st != 200 || err != nil {
		t.Fatalf("ack: %d %v %s", st, err, b)
	}
	if acked.AcknowledgedBy != people["aoperator"].id || acked.People[people["aoperator"].id] != "people-a-operator" {
		t.Fatalf("the answer to an action must name who did it: %s", b)
	}
	if st, b = do(t, srv, "POST", base+"/mute", admin, map[string]any{"muted": true}); st != 200 {
		t.Fatalf("mute: %d %s", st, b)
	}
	if st, b = do(t, srv, "POST", base+"/notes", people["aadmin"].token, map[string]any{"text": "looking"}); st != 200 {
		t.Fatalf("note: %d %s", st, b)
	}

	names, _ := read(people["aadmin"].token)
	if len(names) != 2 || names[people["aoperator"].id] != "people-a-operator" || names[people["aadmin"].id] != "people-a-admin" {
		t.Fatalf("tenant a's administrator reads %v, want its own two people and never the platform owner", names)
	}
	if names, _ = read(people["aoperator"].token); len(names) != 1 || names[people["aoperator"].id] == "" {
		t.Fatalf("an operator reads %v, want only its own name", names)
	}
	if names, eps = read(people["badmin"].token); len(names) != 0 || len(eps) != 1 {
		t.Fatalf("tenant b reads people %v and %d episodes, want none of tenant a's", names, len(eps))
	}
	if names, _ = read(admin); len(names) != 3 {
		t.Fatalf("the platform owner reads %v, want everyone who acted", names)
	}
}
