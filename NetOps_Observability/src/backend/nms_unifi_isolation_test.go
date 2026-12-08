// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"strings"
	"testing"

	"netops/backend/nms"
)

// nms_unifi_isolation_test.go — §3a cross-org isolation for the UniFi
// controller connection, which moved from deployment .env (UNIFI_URL /
// UNIFI_USER / UNIFI_PASSWORD) into NMS Integrations as the per-tenant `unifi`
// connector. Through the real router + auth middleware: each org lists only
// its own controller; another org's controller by id is 404 on GET, PUT,
// DELETE, test and health; ?as_tenant into another org is ignored; the
// password is write-only (never in any response, only the field NAME); and
// the env break-glass stands down while any UniFi integration exists.
func TestNMSUniFiCrossOrgIsolation(t *testing.T) {
	srv, s := newTestServerState(t)
	store := nms.NewMemStore()
	s.nms = newNMSRuntime(store)

	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	pw := "unifi-pw-" + t.Name() // built at run time: no credential-shaped literal

	// Before any UniFi integration exists the env break-glass may poll.
	uiOwns := nmsUniFiConfigured(store)
	if uiOwns(t.Context()) {
		t.Fatal("no UniFi integration yet: the env break-glass must not be suppressed")
	}

	// The catalog offers the connector.
	st, body := do(t, srv, "GET", "/api/nms/connectors", admin, nil)
	if st != 200 || !strings.Contains(string(body), `"vendor":"unifi"`) {
		t.Fatalf("catalog must offer unifi: %d %s", st, body)
	}

	type fixture struct{ tenantID, token, intID string }
	fix := map[string]*fixture{}
	for _, name := range []string{"A", "B"} {
		st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "UniFi Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, b)
		}
		st, b = do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "UniFi Tenant " + name, "org_id": idOf(t, b)})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, b)
		}
		tenantID := idOf(t, b)
		user := "unifi-user-" + name
		if st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenantID,
		}); st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, b)
		}
		f := &fixture{tenantID: tenantID, token: login(t, srv, user, "Passw0rd!2345").Token}
		st, b = do(t, srv, "POST", "/api/nms/integrations", f.token, map[string]any{
			"vendor": "unifi", "displayName": "UniFi " + name, "baseUrl": "https://unifi-" + name + ".example:8443",
			"tenant_id":   "someone-else", // a payload tenant is ignored: the owner comes from the token
			"credentials": map[string]string{"username": "ro", "password": pw, "site": "default"},
		})
		if st != 201 {
			t.Fatalf("org %s create unifi integration: %d %s", name, st, b)
		}
		if strings.Contains(string(b), pw) {
			t.Fatalf("password leaked in the create response: %s", b)
		}
		f.intID = idOf(t, b)
		if c, ok, err := store.Get(t.Context(), tenantID, false, f.intID); err != nil || !ok || c.Tenant != tenantID {
			t.Fatalf("org %s integration owner = %q (ok=%v err=%v), want the caller's tenant %q", name, c.Tenant, ok, err, tenantID)
		}
		fix[name] = f
	}
	a, b := fix["A"], fix["B"]

	list := func(token, asTenant string) []string {
		path := "/api/nms/integrations"
		if asTenant != "" {
			path += "?as_tenant=" + asTenant
		}
		st, body := do(t, srv, "GET", path, token, nil)
		if st != 200 {
			t.Fatalf("GET %s: %d %s", path, st, body)
		}
		if strings.Contains(string(body), pw) {
			t.Fatalf("password leaked in the list: %s", body)
		}
		var r struct {
			Integrations []struct {
				ID string `json:"id"`
			} `json:"integrations"`
		}
		if err := json.Unmarshal(body, &r); err != nil {
			t.Fatalf("decode: %v (%s)", err, body)
		}
		var out []string
		for _, c := range r.Integrations {
			out = append(out, c.ID)
		}
		return out
	}

	// 1) Own-only list.
	if got := list(a.token, ""); len(got) != 1 || got[0] != a.intID {
		t.Fatalf("org A list: %v, want exactly [%s]", got, a.intID)
	}
	if got := list(b.token, ""); len(got) != 1 || got[0] != b.intID {
		t.Fatalf("org B list: %v, want exactly [%s]", got, b.intID)
	}
	// 2) as_tenant into another org is ignored.
	if got := list(a.token, b.tenantID); len(got) != 1 || got[0] != a.intID {
		t.Fatalf("org A ?as_tenant=%s: %v", b.tenantID, got)
	}
	// 3) Another org's controller by id: 404 everywhere, never existence-revealing.
	for _, c := range []struct{ method, suffix string }{
		{"GET", ""}, {"PUT", ""}, {"DELETE", ""}, {"POST", "/test"}, {"GET", "/health"}, {"POST", "/poll"},
	} {
		var reqBody any
		if c.method == "PUT" {
			reqBody = map[string]any{"baseUrl": "https://attacker.example", "credentials": map[string]string{"password": "x"}}
		}
		if st, _ := do(t, srv, c.method, "/api/nms/integrations/"+b.intID+c.suffix, a.token, reqBody); st != 404 {
			t.Fatalf("org A %s %s on org B's controller: %d, want 404", c.method, c.suffix, st)
		}
	}
	if c, ok, _ := store.Get(t.Context(), b.tenantID, false, b.intID); !ok || c.BaseURL != "https://unifi-B.example:8443" {
		t.Fatalf("org B's controller changed by org A: %+v ok=%v", c, ok)
	}
	if _, names, err := store.Credentials(t.Context(), b.tenantID, b.intID); err != nil || len(names) != 3 {
		t.Fatalf("org B's credentials changed by org A: %v %v", names, err)
	}
	// 4) Own GET: field NAMES only, never the password.
	st, body = do(t, srv, "GET", "/api/nms/integrations/"+a.intID, a.token, nil)
	if st != 200 || strings.Contains(string(body), pw) {
		t.Fatalf("own GET: %d %s", st, body)
	}
	var got struct {
		Vendor              string   `json:"vendor"`
		CredentialFieldsSet []string `json:"credentialFieldsSet"`
		WebhookURL          string   `json:"webhookUrl"`
	}
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Vendor != "unifi" || len(got.CredentialFieldsSet) != 3 || got.WebhookURL != "" {
		t.Fatalf("own UniFi integration: %+v (poll-only: no webhook URL)", got)
	}

	// 5) Any UniFi integration — paused too — makes the env break-glass stand down.
	if !uiOwns(t.Context()) {
		t.Fatal("a UI-configured UniFi integration exists: the env break-glass must stand down")
	}
	if st, b2 := do(t, srv, "PUT", "/api/nms/integrations/"+a.intID, a.token, map[string]any{"enabled": false}); st != 200 {
		t.Fatalf("pause: %d %s", st, b2)
	}
	if !uiOwns(t.Context()) {
		t.Fatal("a paused UniFi integration still owns the controller")
	}

	// 6) FEATURE_UNIFI off: the type is withdrawn — not offered, not creatable —
	//    while a stored integration can still be paused/edited (no panic).
	s.nms.Registry().Remove("unifi")
	if st, body := do(t, srv, "GET", "/api/nms/connectors", admin, nil); st != 200 || strings.Contains(string(body), `"vendor":"unifi"`) {
		t.Fatalf("withdrawn connector still offered: %d %s", st, body)
	}
	if st, _ := do(t, srv, "POST", "/api/nms/integrations", a.token, map[string]any{"vendor": "unifi", "baseUrl": "https://u.example"}); st != 400 {
		t.Fatalf("create of a withdrawn connector: %d, want 400", st)
	}
	if st, b2 := do(t, srv, "PUT", "/api/nms/integrations/"+a.intID, a.token, map[string]any{"displayName": "renamed"}); st != 200 {
		t.Fatalf("edit of a stored integration of a withdrawn connector: %d %s", st, b2)
	}
}
