// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_signin_isolation_test.go — §3a for "how people sign in to devices" and
// the separate account for packet captures, through the real wiring: each
// workspace reads, writes and captures with its own only.

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netops/backend/internal/configstore"
	"netops/backend/internal/pcap"
)

func loginInput(user string) configstore.LoginInput {
	return configstore.LoginInput{Username: user, Password: "x"}
}

func signInServer(t *testing.T) *server {
	t.Helper()
	s := pcapServer(t)
	dir := t.TempDir()
	t.Setenv("CONFIG_BACKUP_LOGINS_FILE", filepath.Join(dir, "device_logins.json"))
	t.Setenv("CAPTURE_LOGINS_FILE", filepath.Join(dir, "capture_logins.json"))
	t.Setenv("DEVICE_SIGNIN_FILE", filepath.Join(dir, "signin.json"))
	if err := s.buildDeviceLogins(); err != nil {
		t.Fatal(err)
	}
	return s
}

func TestDeviceSignInBelongsToOneWorkspace(t *testing.T) {
	s := signInServer(t)
	paths := map[http.Handler]string{
		s.deviceSignInAPI: "/api/config/device-signin",
		s.captureLoginAPI: "/api/config/capture-login",
	}
	do := func(h http.Handler, method, body string, c jwtClaims) (int, string) {
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req(method, paths[h], body, c))
		return w.Code, w.Body.String()
	}
	must := func(h http.Handler, body string, c jwtClaims) {
		t.Helper()
		if code, raw := do(h, http.MethodPut, body, c); code != http.StatusOK || strings.Contains(raw, "Pw-1") {
			t.Fatalf("PUT = %d %s", code, raw)
		}
	}
	const saved = `{"mode":"saved","capture_account":"capture"}`
	acmeDev, globexDev := pcap.Device{ID: "acme-core", TenantID: "acme"}, pcap.Device{ID: "globex-core", TenantID: "globex"}
	uses := func(dev pcap.Device) string {
		t.Helper()
		p := pcap.Principal{Tenant: dev.TenantID, Subject: "op"}
		name, _, ok := savedCaptureLogin{s}.Name(p, dev)
		cred, _, opened, err := savedCaptureLogin{s}.Open(p, dev)
		if err != nil || ok != opened || name != cred.Username {
			t.Fatalf("%s: Name = %q %v, Open = %q %v %v", dev.ID, name, ok, cred.Username, opened, err)
		}
		return name
	}

	// An account alone changes nothing: the workspace still asks.
	must(s.captureLoginAPI, `{"username":"acme-cap","password":"AcmePw-1"}`, tAdmin("acme"))
	if u := uses(acmeDev); u != "" {
		t.Errorf("captures used %q before the workspace chose it", u)
	}
	// as_tenant from a tenant user is ignored: this lands in acme.
	acting := tAdmin("acme")
	acting.ActingTenant = "globex"
	must(s.deviceSignInAPI, saved, acting)
	if u := uses(acmeDev); u != "acme-cap" {
		t.Errorf("acme captures as %q", u)
	}
	for _, h := range []http.Handler{s.deviceSignInAPI, s.captureLoginAPI} {
		if code, raw := do(h, http.MethodGet, "", tAdmin("globex")); code != 200 || strings.Contains(raw, "acme") || strings.Contains(raw, "saved") {
			t.Errorf("TENANT LEAK: globex reads %d %s", code, raw)
		}
	}
	// The other workspace chose a saved account and has none: it asks. It gets
	// neither acme's account nor the platform's device login.
	must(s.deviceSignInAPI, saved, tAdmin("globex"))
	if _, err := s.configLogins.Set("global", loginInput("plat-ro"), "root"); err != nil {
		t.Fatal(err)
	}
	for _, account := range []string{"capture", "device"} {
		must(s.deviceSignInAPI, `{"mode":"saved","capture_account":"`+account+`"}`, tAdmin("globex"))
		if u := uses(globexDev); u != "" {
			t.Errorf("TENANT LEAK: globex captures as %q", u)
		}
	}
	if _, err := s.configLogins.Set("globex", loginInput("globex-ro"), "adm"); err != nil {
		t.Fatal(err)
	}
	if u := uses(globexDev); u != "globex-ro" {
		t.Errorf("globex chose its device login and captures as %q", u)
	}
	if u := uses(pcap.Device{ID: "untagged"}); u != "" {
		t.Errorf("a device of no workspace captures as %q", u)
	}

	// Only the workspace administrator changes either, and nobody without a
	// workspace does.
	for _, h := range []http.Handler{s.deviceSignInAPI, s.captureLoginAPI} {
		body := saved
		if h == http.Handler(s.captureLoginAPI) {
			body = `{"username":"x","password":"y"}`
		}
		operator := jwtClaims{Sub: "op@acme", Role: RoleOperator, Tenant: "acme"}
		for _, c := range []jwtClaims{operator, tViewer("acme"), platformOwner()} {
			if code, raw := do(h, http.MethodPut, body, c); code != http.StatusForbidden && code != http.StatusBadRequest {
				t.Errorf("%s (%s) wrote: %d %s", c.Sub, c.Role, code, raw)
			}
		}
	}
	if u := uses(acmeDev); u != "acme-cap" {
		t.Errorf("a refused write changed acme's account to %q", u)
	}
}
