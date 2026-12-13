// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// audit_changes_test.go — a change record says what the change replaced, and
// never shows a secret (owner 2026-12-13).

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
)

// changeText renders the newest record of an action as "field: old > new; …".
func changeText(t *testing.T, rows []map[string]any, action string) string {
	t.Helper()
	row := findRow(rows, func(_, d map[string]any) bool { return d["action"] == action })
	if row == nil {
		t.Fatalf("no %s record", action)
	}
	detail, _ := row["detail"].(map[string]any)
	list, _ := detail["changes"].([]any)
	parts := make([]string, 0, len(list))
	for _, e := range list {
		c, _ := e.(map[string]any)
		parts = append(parts, asStr(c["field"])+": "+asStr(c["old"])+" > "+asStr(c["new"]))
	}
	return strings.Join(parts, "; ")
}

func TestChangeRecordsShowOldAndNewValues(t *testing.T) {
	srv, s := newTestServerState(t)
	s.governance = newTenantGovernanceStore(filepath.Join(t.TempDir(), "governance.json"))
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	const first, second = "Passw0rd!2345", "N3w-Secret!9876"
	id := createUserID(t, srv, admin, map[string]any{
		"username": "dana", "password": first, "role": "read-only", "tenant_id": "acme", "email": "dana@acme.example"})
	send := func(method, path string, body map[string]any, want int) {
		t.Helper()
		if st, b := do(t, srv, method, path, admin, body); st != want {
			t.Fatalf("%s %s: %d %s", method, path, st, b)
		}
	}
	has := func(action string, want ...string) {
		t.Helper()
		got := changeText(t, auditRows(t, srv, admin), action)
		for _, w := range want {
			if !strings.Contains(got, w) {
				t.Errorf("%s: want %q in %q", action, w, got)
			}
		}
	}
	has("user.created", "username:  > dana", "role:  > read-only", "password:  > changed, value (hidden)")

	send("PATCH", "/api/users/"+id, map[string]any{"role": "operator", "password": second}, http.StatusOK)
	has("user.updated", "role: read-only > operator", "password:  > changed, value (hidden)")
	if got := changeText(t, auditRows(t, srv, admin), "user.updated"); strings.Contains(got, "email") || strings.Contains(got, "username") {
		t.Errorf("a field that did not change is listed: %s", got)
	}

	// The profile part of a request whose password is refused IS saved, so the
	// record of that refusal must still say what changed.
	send("PATCH", "/api/users/"+id, map[string]any{"display_name": "Dana Lee", "password": "x"}, http.StatusBadRequest)
	has("user.updated", "display_name:  > Dana Lee")

	send("DELETE", "/api/users/"+id, nil, http.StatusNoContent)
	has("user.deleted", "username: dana > ", "role: operator > ")

	send("POST", "/api/roles", map[string]any{"id": "noc", "name": "NOC", "permissions": map[string]int{"alerts": 1}}, http.StatusCreated)
	has("role.created", "permissions.alerts:  > read")
	send("PUT", "/api/roles/noc", map[string]any{"name": "NOC", "permissions": map[string]int{"alerts": 2}}, http.StatusOK)
	has("role.updated", "permissions.alerts: read > write")
	send("DELETE", "/api/roles/noc", nil, http.StatusNoContent)
	has("role.deleted", "name: NOC > ")

	st, b := do(t, srv, "GET", "/api/security-settings?scope=acme", admin, nil)
	var settings map[string]any
	if err := json.Unmarshal(b, &settings); st != http.StatusOK || err != nil {
		t.Fatalf("settings: %d %v", st, err)
	}
	settings["min_password_length"] = 14
	send("PUT", "/api/security-settings?scope=acme", settings, http.StatusOK)
	if got := changeText(t, auditRows(t, srv, admin), "security_settings.updated"); got != "min_password_length: 8 > 14" {
		t.Errorf("security settings: %q", got)
	}
	send("PUT", "/api/settings/rca-window", map[string]any{"rca_window_hours": 12}, http.StatusOK)
	has("set_rca_window", "rca_window_hours: ", " > 12")

	all, err := json.Marshal(auditRows(t, srv, admin))
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{first, second} {
		if strings.Contains(string(all), secret) {
			t.Error("a password reached the audit log")
		}
	}
	// §3a: the change was made in the platform's scope; another tenant's
	// administrator must not read the values.
	createUserID(t, srv, admin, map[string]any{
		"username": "gus", "password": first, "role": "super-admin", "tenant_id": "globex"})
	gus, err := json.Marshal(auditRows(t, srv, login(t, srv, "gus", first).Token))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(gus), "dana") {
		t.Error("CROSS-TENANT LEAK: globex reads acme's account changes")
	}
}

// The device login has its own record: who the login is, never what opens it.
func TestDeviceLoginRecordShowsTheNameNeverTheSecret(t *testing.T) {
	fx := cfgServer(t)
	repo := &recordingAuditRepo{}
	fx.s.audit = repo
	put := func(body string) {
		t.Helper()
		if code, _, raw := loginDo(t, fx.s, http.MethodPut, body, tAdmin("acme")); code != http.StatusOK {
			t.Fatalf("PUT = %d %s", code, raw)
		}
	}
	put(`{"username":"acme-ro","password":"AcmePw-1"}`)
	put(`{"username":"acme-noc","password":"AcmePw-2"}`)
	if code, _, raw := loginDo(t, fx.s, http.MethodDelete, "", tAdmin("acme")); code != http.StatusOK {
		t.Fatalf("DELETE = %d %s", code, raw)
	}
	b, err := json.Marshal(repo.recorded)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "AcmePw") {
		t.Fatal("§8: a device password reached the audit log")
	}
	if len(repo.recorded) != 3 {
		t.Fatalf("want 3 records, got %s", b)
	}
	for i, want := range []string{
		`{"field":"username","old":"","new":"acme-ro"}`,
		`{"field":"username","old":"acme-ro","new":"acme-noc"}`,
		`{"field":"username","old":"acme-noc","new":""}`,
	} {
		one, err := json.Marshal(repo.recorded[i])
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(one), want) || repo.recorded[i].Tenant != "acme" {
			t.Errorf("record %d: want %s in %s", i, want, one)
		}
	}
}
