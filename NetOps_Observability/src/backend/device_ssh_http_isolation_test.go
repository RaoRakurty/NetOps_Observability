// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_ssh_http_isolation_test.go — CLAUDE.md §3a for the device SSH
// console's HTTPS-streaming transport (template: org_isolation_test.go),
// through the REAL router + auth middleware. A session answers ONLY to the
// (tenant, user, device) that opened it: another user in the same tenant,
// another tenant, the platform owner, and an as_tenant / X-Acting-Tenant
// switch all get the SAME 404 an unknown session gets — never a hint that the
// session exists — and none of them can stream, type into, resize or close it.

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"testing"

	"netops/backend/internal/devicessh"
	"netops/backend/models"
)

func sshReqH(t *testing.T, f *wsFix, method, path, token, sid string, hdr map[string]string, body []byte) int {
	t.Helper()
	var r io.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	req, err := http.NewRequest(method, f.srv.URL+path, r)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	if sid != "" {
		req.Header.Set(devicessh.HeaderSession, sid)
	}
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// sessionCalls are the four per-session operations, each returning its status.
func sessionCalls(t *testing.T, f *wsFix, device, token, sid string, hdr map[string]string, query string) map[string]int {
	t.Helper()
	base := "/api/devices/" + device + "/ssh/sessions"
	in := sshJSON(t, map[string]any{"seq": 1, "data": base64.StdEncoding.EncodeToString([]byte("rm -rf /\r"))})
	return map[string]int{
		"stream": sshReqH(t, f, "GET", base+"/stream"+query, token, sid, hdr, nil),
		"input":  sshReqH(t, f, "POST", base+"/input"+query, token, sid, hdr, in),
		"resize": sshReqH(t, f, "POST", base+"/resize"+query, token, sid, hdr, sshJSON(t, map[string]int{"cols": 10, "rows": 10})),
		"close":  sshReqH(t, f, "DELETE", base+query, token, sid, hdr, nil),
	}
}

func assertAll404(t *testing.T, who string, got map[string]int) {
	t.Helper()
	for op, st := range got {
		if st != http.StatusNotFound {
			t.Errorf("%s %s: %d, want 404", who, op, st)
		}
	}
}

func TestDeviceSSHHTTPSessionIsolation(t *testing.T) {
	f := newSSHDevFix(t)
	admin := login(t, f.srv, "admin", "Passw0rd!2345").Token

	// A second operator in acme, and tenant beta with its own operator + device.
	if st, b := do(t, f.srv, "POST", "/api/users", admin, map[string]any{
		"username": "op2-acme", "password": "Passw0rd!2345", "role": "operator", "tenant_id": "acme",
	}); st != 201 {
		t.Fatalf("create op2-acme: %d %s", st, b)
	}
	if st, b := do(t, f.srv, "POST", "/api/tenants", admin, map[string]any{"name": "Beta", "slug": "beta"}); st != 201 {
		t.Fatalf("create beta: %d %s", st, b)
	}
	if st, b := do(t, f.srv, "POST", "/api/users", admin, map[string]any{
		"username": "op-beta", "password": "Passw0rd!2345", "role": "operator", "tenant_id": "beta",
	}); st != 201 {
		t.Fatalf("create op-beta: %d %s", st, b)
	}
	f.s.discovery.Upsert(models.Device{ID: "dev-beta", Name: "dev-beta", Address: f.dev.Host, TenantID: "beta", Source: "manual"})
	op2 := login(t, f.srv, "op2-acme", "Passw0rd!2345").Token
	beta := login(t, f.srv, "op-beta", "Passw0rd!2345").Token

	st, sid, body := openSSHHTTP(t, f, f.opToken, sshTestPassword)
	if st != http.StatusCreated {
		t.Fatalf("acme open: %d %s", st, body)
	}

	// Same tenant, different user: the session is invisible.
	assertAll404(t, "op2-acme", sessionCalls(t, f.wsFix, "dev-ssh", op2, sid, nil, ""))
	// Another tenant: the device itself is invisible (404), and naming the
	// session against beta's own device is the same 404.
	assertAll404(t, "op-beta@dev-ssh", sessionCalls(t, f.wsFix, "dev-ssh", beta, sid, nil, ""))
	assertAll404(t, "op-beta@dev-beta", sessionCalls(t, f.wsFix, "dev-beta", beta, sid, nil, ""))
	// as_tenant / X-Acting-Tenant into acme is ignored for a tenant-scoped user.
	assertAll404(t, "op-beta as acme", sessionCalls(t, f.wsFix, "dev-ssh", beta, sid,
		map[string]string{"X-Acting-Tenant": "acme"}, "?as_tenant=acme"))
	// The platform owner reaches the device, but not someone else's session.
	assertAll404(t, "platform admin", sessionCalls(t, f.wsFix, "dev-ssh", admin, sid, nil, ""))
	// beta cannot even mint a ticket for acme's device.
	if st, _ := ticket(t, f.wsFix, beta, "dev-ssh"); st != http.StatusNotFound {
		t.Fatalf("beta ticket for acme device: %d, want 404", st)
	}

	// None of that touched the session: the owner still types into it, and the
	// device never saw the intruders' input.
	if st := sendInput(t, f.wsFix, f.opToken, sid, 1, "show ver\r"); st != http.StatusOK {
		t.Fatalf("owner input after the probes: %d", st)
	}
	sshEventually(t, "owner input", func() bool { return f.dev.Input() == "show ver\r" })
	// The owner's own as_tenant switch into beta is ignored, so the owner keeps
	// its session (and gains nothing in beta).
	if st := sshReqH(t, f.wsFix, "POST", "/api/devices/dev-ssh/ssh/sessions/resize?as_tenant=beta", f.opToken, sid,
		map[string]string{"X-Acting-Tenant": "beta"}, sshJSON(t, map[string]int{"cols": 90, "rows": 30})); st != http.StatusNoContent {
		t.Fatalf("owner resize with as_tenant=beta: %d, want 204", st)
	}

	// Own-only the other way round: op2's session is invisible to op-acme.
	st, sid2, body := openSSHHTTP(t, f, op2, sshTestPassword)
	if st != http.StatusCreated {
		t.Fatalf("op2 open: %d %s", st, body)
	}
	assertAll404(t, "op-acme on op2's session", sessionCalls(t, f.wsFix, "dev-ssh", f.opToken, sid2, nil, ""))

	// And an unknown id is indistinguishable from a foreign one.
	assertAll404(t, "unknown sid", sessionCalls(t, f.wsFix, "dev-ssh", f.opToken, "AAAAAAAAAAAAAAAAAAAAAA", nil, ""))
	assertAll404(t, "no sid", sessionCalls(t, f.wsFix, "dev-ssh", f.opToken, "", nil, ""))

	for _, s := range []struct{ tok, sid string }{{f.opToken, sid}, {op2, sid2}} {
		if st := sshReqH(t, f.wsFix, "DELETE", "/api/devices/dev-ssh/ssh/sessions", s.tok, s.sid, nil, nil); st != http.StatusNoContent {
			t.Fatalf("owner close: %d", st)
		}
	}
}
