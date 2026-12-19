// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/tlsprobe"
)

// Infra-stack monitoring is platform-owner-only: a tenant-scoped principal —
// even a tenant super-admin — gets 403, while the cross-tenant platform owner is
// allowed through. (We don't assert component status here; the probes hit the
// network and we only care about the access boundary.)
func TestStackHealthPlatformOwnerOnly(t *testing.T) {
	s := &server{}

	cases := []struct {
		name   string
		claims jwtClaims
		want   int
	}{
		{"tenant operator", jwtClaims{Sub: "a@acme", Role: RoleOperator, Tenant: "acme"}, http.StatusForbidden},
		{"tenant super-admin", jwtClaims{Sub: "alice", Role: RoleSuperAdmin, Tenant: "acme"}, http.StatusForbidden},
		{"platform owner (global super-admin)", jwtClaims{Sub: "root", Role: RoleSuperAdmin, Tenant: TenantGlobal}, http.StatusOK},
		{"platform owner (unbound super-admin)", jwtClaims{Sub: "root", Role: RoleSuperAdmin}, http.StatusOK},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			s.handleStackHealth(w, req("GET", "/api/stack/health", "", tc.claims))
			if w.Code != tc.want {
				t.Fatalf("status = %d, want %d (body: %s)", w.Code, tc.want, w.Body.String())
			}
		})
	}
}

// An unauthenticated request (no claims in context) is rejected before any probe.
func TestStackHealthRequiresAuth(t *testing.T) {
	s := &server{}
	w := httptest.NewRecorder()
	s.handleStackHealth(w, httptest.NewRequest("GET", "/api/stack/health", nil))
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

type encryptionReply struct {
	Encryption struct {
		Enabled   bool                      `json:"enabled"`
		Endpoints []tlsprobe.EndpointStatus `json:"endpoints"`
		Findings  *[]map[string]any         `json:"findings"`
	} `json:"encryption"`
}

// Encryption off is said outright: no certificate rows, and the checks that did
// not pass are still listed with their fix.
func TestStackHealthSaysEncryptionIsOff(t *testing.T) {
	t.Setenv("TLS_CERT_FILE", "")
	t.Setenv("TLS_KEY_FILE", "")
	got := (&server{}).encryptionHealth(time.Now())
	raw, err := json.Marshal(map[string]any{"encryption": got})
	if err != nil {
		t.Fatal(err)
	}
	var r encryptionReply
	if err := json.Unmarshal(raw, &r); err != nil {
		t.Fatal(err)
	}
	if r.Encryption.Enabled || len(r.Encryption.Endpoints) != 0 {
		t.Fatalf("plaintext install reads as encrypted: %s", raw)
	}
	if r.Encryption.Findings == nil || !strings.Contains(string(raw), `"TLS-001"`) {
		t.Fatalf("the plaintext listener must be listed: %s", raw)
	}
	for _, f := range *r.Encryption.Findings {
		if f["severity"] == "info" || f["remedy"] == "" {
			t.Errorf("only problems with a fix belong here: %v", f)
		}
	}
}

// Before the first sweep every watched service is listed as not checked, never
// left out and never shown as fine.
func TestStackHealthListsUncheckedCertificates(t *testing.T) {
	p, err := tlsprobe.New("", nil)
	if err != nil {
		t.Fatal(err)
	}
	s := &server{tlsPeerProber: p}
	rows, ok := s.encryptionHealth(time.Now())["endpoints"].([]tlsprobe.EndpointStatus)
	if !ok || len(rows) < 10 {
		t.Fatalf("rows = %v", rows)
	}
	for _, r := range rows {
		if r.State != tlsprobe.StateNotChecked || r.NotAfter != nil {
			t.Errorf("%s = %+v, want not checked", r.Name, r)
		}
	}
}

// The internal service list never reaches a tenant, whatever its role, also when
// it asks for another tenant; and the retired posture routes are gone.
func TestEncryptionStatusIsPlatformOnly(t *testing.T) {
	srv, s := newTestServerState(t)
	p, err := tlsprobe.New("", nil)
	if err != nil {
		t.Fatal(err)
	}
	s.tlsPeerProber = p
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (string, string) {
		st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Org " + name})
		if st != 201 {
			t.Fatalf("create org: %d %s", st, b)
		}
		st, b = do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Tenant " + name, "org_id": idOf(t, b)})
		if st != 201 {
			t.Fatalf("create tenant: %d %s", st, b)
		}
		tenant := idOf(t, b)
		if st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": "enc-" + name, "password": "Passw0rd!2345", "role": "admin", "tenant_id": tenant,
		}); st != 201 {
			t.Fatalf("create user: %d %s", st, b)
		}
		return tenant, login(t, srv, "enc-"+name, "Passw0rd!2345").Token
	}
	_, tokenA := mk("a")
	tenantB, _ := mk("b")

	for _, path := range []string{"/api/stack/health", "/api/stack/health?as_tenant=" + tenantB} {
		if st, b := do(t, srv, "GET", path, tokenA, nil); st != 403 || strings.Contains(string(b), "PostgreSQL") {
			t.Errorf("tenant admin %s: %d %s", path, st, b)
		}
	}
	st, b := do(t, srv, "GET", "/api/stack/health", admin, nil)
	var r encryptionReply
	if err := json.Unmarshal(b, &r); st != 200 || err != nil || !r.Encryption.Enabled || len(r.Encryption.Endpoints) < 10 {
		t.Fatalf("platform owner: %d %v %s", st, err, b)
	}
	for _, path := range []string{"/api/security/transport-posture", "/api/security/transport-posture/export"} {
		if st, _ := do(t, srv, "GET", path, admin, nil); st != 404 {
			t.Errorf("%s still answers: %d", path, st)
		}
	}
}
