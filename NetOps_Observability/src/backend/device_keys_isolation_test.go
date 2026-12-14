// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_keys_isolation_test.go — §3a for confirmed SSH fingerprints, through the
// real routes: a workspace lists and confirms its own devices only, even where
// another workspace uses the same address, and removing a saved key removes the
// confirmation with it.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/models"
)

func TestDeviceKeysIsolation(t *testing.T) {
	plain, s, a, b := experienceFixtures(t)
	dir := t.TempDir()
	s.sshHosts = newSSHHostStore(filepath.Join(dir, "pins.json"))
	t.Setenv("DEVICE_KEYS_FILE", filepath.Join(dir, "confirmed.json"))
	if err := s.buildDeviceKeys(time.Now, func(m string, f map[string]any) { t.Errorf("%s %v", m, f) }); err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api/config/device-keys", s.deviceKeysAPI.ServeHTTP)
	mux.Handle("/", plain.Config.Handler)
	srv := httptest.NewServer(s.withAuth(s.withAudit(mux)))
	t.Cleanup(srv.Close)
	const addr, key = "10.0.0.1", "/api/config/device-keys"
	for id, f := range map[string]*orgFixture{"key-a": a, "key-b": b} {
		if err := s.discovery.Upsert(models.Device{ID: id, Name: id, Address: addr, TenantID: f.tenantID, Source: "manual"}); err != nil {
			t.Fatal(err)
		}
		s.sshHosts.check(strings.ToLower(f.tenantID), addr, "SHA256:same")
	}
	// The fixture's people are operators; confirming needs an administrator.
	opB, root := b.token, login(t, srv, "admin", "Passw0rd!2345").Token
	for name, f := range map[string]*orgFixture{"keys-adm-a": a, "keys-adm-b": b} {
		if code, body := do(t, srv, "POST", "/api/users", root, map[string]any{
			"username": name, "password": "Passw0rd!2345", "role": "admin", "tenant_id": f.tenantID}); code != 201 {
			t.Fatalf("create %s: %d %s", name, code, body)
		}
		f.token = login(t, srv, name, "Passw0rd!2345").Token
	}
	states := func(token, query string) map[string]string {
		t.Helper()
		code, body := do(t, srv, "GET", key+query, token, nil)
		var v struct {
			Devices []struct{ ID, State string } `json:"devices"`
		}
		if err := json.Unmarshal(body, &v); code != 200 || err != nil {
			t.Fatalf("GET = %d %s %v", code, body, err)
		}
		out := map[string]string{}
		for _, d := range v.Devices {
			if d.ID == "key-a" || d.ID == "key-b" {
				out[d.ID] = d.State
			}
		}
		return out
	}
	confirm := func(token, id, query string) int {
		t.Helper()
		code, _ := do(t, srv, "POST", key+query, token, map[string]any{"devices": []map[string]string{{"id": id, "fingerprint": "SHA256:same"}}})
		return code
	}
	want := func(when, token, query, id, state string) {
		t.Helper()
		if got := states(token, query); len(got) != 1 || got[id] != state {
			t.Errorf("%s: %v, want only %s %s", when, got, id, state)
		}
	}

	want("A at first", a.token, "", "key-a", "unconfirmed")
	want("A asking as B", a.token, "?as_tenant="+b.tenantID, "key-a", "unconfirmed")
	if code := confirm(a.token, "key-b", "?as_tenant="+b.tenantID); code != 404 {
		t.Errorf("confirming another workspace's device = %d, want 404", code)
	}
	if code := confirm("", "key-a", ""); code != 401 {
		t.Errorf("without a session = %d", code)
	}
	if code := confirm(a.token, "key-a", ""); code != 200 {
		t.Fatalf("own device = %d", code)
	}
	want("A after confirming", a.token, "", "key-a", "confirmed")
	want("B, same address and key", b.token, "", "key-b", "unconfirmed")

	if code := confirm(opB, "key-b", ""); code != 403 {
		t.Errorf("an operator confirming = %d, want 403", code)
	}
	if code := confirm(b.token, "key-b", ""); code != 200 {
		t.Fatalf("B's own device = %d", code)
	}

	if code, body := do(t, srv, "DELETE", "/api/devices/key-a/ssh-host-key", a.token, nil); code != 200 {
		t.Fatalf("removing the key = %d %s", code, body)
	}
	s.sshHosts.check(strings.ToLower(a.tenantID), addr, "SHA256:same") // the same key answers again
	want("A after removing the key", a.token, "", "key-a", "unconfirmed")
	want("B after A removed its key", b.token, "", "key-b", "confirmed")

	events, err := s.audit.List("", true, auditQuery{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	who := map[string]string{}
	for _, e := range events {
		if e.Detail["action"] == "ssh_host_key_confirmed" {
			who[e.Detail["device"].(string)] = strings.ToLower(e.Tenant)
			if e.Actor == "" || e.Detail["fingerprint"] != "SHA256:same" {
				t.Errorf("audit row = %+v", e)
			}
		}
	}
	if len(who) != 2 || who["key-a"] != strings.ToLower(a.tenantID) || who["key-b"] != strings.ToLower(b.tenantID) {
		t.Errorf("audited = %v", who)
	}
}
