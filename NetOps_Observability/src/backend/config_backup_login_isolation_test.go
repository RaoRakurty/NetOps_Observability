// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// config_backup_login_isolation_test.go — the CLAUDE.md §3a rule-5 cross-org
// test for the BACKUP LOGIN (/api/config/backup-login), through the REAL wiring:
// buildDeviceLogins() constructs the store and the API, and the gate under test
// is the production s.configLoginAuthz.
//
// Proven here:
//   - a tenant reads and writes ONLY its own login; another tenant's GET says
//     "not configured" and never carries the first tenant's username;
//   - ?as_tenant / ActingTenant into another org is IGNORED for a tenant user
//     (the write lands in its own scope), and HONOURED (narrowing) for the
//     platform owner;
//   - the platform default is written only by the platform owner — a provider
//     -tenant operator who is not the owner is refused (§3a rule 3);
//   - a read-only user can read but not change the login;
//   - a capture resolves the device OWNER's login, then the platform default,
//     then the install-time env default, and "Back up now" with none answers
//     409 backup_login_missing instead of a silent 202.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netops/backend/internal/configstore"
	"netops/backend/internal/pcap"
)

func loginDo(t *testing.T, s *server, method, body string, claims jwtClaims) (int, map[string]any, string) {
	t.Helper()
	w := httptest.NewRecorder()
	s.configLoginAPI.ServeHTTP(w, req(method, "/api/config/backup-login", body, claims))
	var out map[string]any
	_ = json.Unmarshal(w.Body.Bytes(), &out)
	return w.Code, out, w.Body.String()
}

func loginUser(out map[string]any) (bool, string) {
	l, _ := out["login"].(map[string]any)
	configured, _ := l["configured"].(bool)
	user, _ := l["username"].(string)
	return configured, user
}

func TestBackupLoginIsOwnTenantOnly(t *testing.T) {
	fx := cfgServer(t)
	s := fx.s

	code, out, raw := loginDo(t, s, http.MethodPut, `{"username":"acme-ro","password":"AcmePw-1"}`, tAdmin("acme"))
	if code != http.StatusOK {
		t.Fatalf("acme PUT = %d %s", code, raw)
	}
	if strings.Contains(raw, "AcmePw-1") {
		t.Fatal("§8: the password was echoed")
	}
	if c, u := loginUser(out); !c || u != "acme-ro" || out["scope"] != "tenant" {
		t.Fatalf("acme view = %v", out)
	}

	code, out, raw = loginDo(t, s, http.MethodGet, "", tAdmin("globex"))
	if code != http.StatusOK {
		t.Fatalf("globex GET = %d", code)
	}
	if c, _ := loginUser(out); c || strings.Contains(raw, "acme-ro") || out["effective"] != "none" {
		t.Fatalf("TENANT LEAK: globex sees acme's login: %s", raw)
	}

	// globex sets its own; acme's is untouched.
	if code, _, raw = loginDo(t, s, http.MethodPut, `{"username":"globex-ro","password":"GlobexPw-1"}`, tAdmin("globex")); code != 200 {
		t.Fatalf("globex PUT = %d %s", code, raw)
	}
	_, out, raw = loginDo(t, s, http.MethodGet, "", tAdmin("acme"))
	if _, u := loginUser(out); u != "acme-ro" || strings.Contains(raw, "globex") {
		t.Fatalf("TENANT LEAK: globex's write touched acme: %s", raw)
	}

	// globex clears its own; acme's survives.
	if code, _, _ = loginDo(t, s, http.MethodDelete, "", tAdmin("globex")); code != 200 {
		t.Fatalf("globex DELETE = %d", code)
	}
	if _, out, _ = loginDo(t, s, http.MethodGet, "", tAdmin("acme")); func() bool { c, _ := loginUser(out); return !c }() {
		t.Fatal("TENANT LEAK: globex's DELETE removed acme's login")
	}
}

func TestBackupLoginActingTenantIgnoredForTenantUsers(t *testing.T) {
	fx := cfgServer(t)
	s := fx.s

	// A tenant user carrying ActingTenant=globex (what ?as_tenant would try).
	c := tAdmin("acme")
	c.ActingTenant = "globex"
	if code, _, raw := loginDo(t, s, http.MethodPut, `{"username":"sneaky","password":"p1"}`, c); code != 200 {
		t.Fatalf("PUT = %d %s", code, raw)
	}
	if _, out, raw := loginDo(t, s, http.MethodGet, "", tAdmin("globex")); func() bool { c, _ := loginUser(out); return c }() {
		t.Fatalf("TENANT LEAK: as_tenant wrote globex's login: %s", raw)
	}
	if _, out, _ := loginDo(t, s, http.MethodGet, "", tAdmin("acme")); func() bool { _, u := loginUser(out); return u != "sneaky" }() {
		t.Fatal("the write should have landed in acme's own scope")
	}

	// The platform owner narrowing INTO globex writes globex's login.
	owner := platformOwner()
	owner.ActingTenant = "globex"
	if code, out, raw := loginDo(t, s, http.MethodPut, `{"username":"set-by-owner","password":"p2"}`, owner); code != 200 || out["scope"] != "tenant" {
		t.Fatalf("owner-in-globex PUT = %d %s", code, raw)
	}
	if _, out, _ := loginDo(t, s, http.MethodGet, "", tAdmin("globex")); func() bool { _, u := loginUser(out); return u != "set-by-owner" }() {
		t.Fatal("the owner's narrowed write did not land in globex")
	}
}

func TestBackupLoginPlatformDefaultIsPlatformOwnerOnly(t *testing.T) {
	fx := cfgServer(t)
	s := fx.s

	// A provider-tenant user who is NOT the platform owner reads the platform
	// scope but cannot change it.
	provider := jwtClaims{Sub: "ops@provider", Role: RoleOperator, Tenant: TenantGlobal}
	code, out, _ := loginDo(t, s, http.MethodGet, "", provider)
	if code != 200 || out["scope"] != "platform" || out["can_edit"] != false {
		t.Fatalf("provider operator GET = %d %v", code, out)
	}
	if code, _, _ = loginDo(t, s, http.MethodPut, `{"username":"x","password":"y"}`, provider); code != http.StatusForbidden {
		t.Fatalf("§3a rule 3: a non-owner wrote the platform default (%d)", code)
	}

	// The platform owner (All tenants view) writes it.
	code, out, raw := loginDo(t, s, http.MethodPut, `{"username":"platform-ro","password":"PlatPw-1"}`, platformOwner())
	if code != 200 || out["scope"] != "platform" {
		t.Fatalf("owner PUT = %d %s", code, raw)
	}
	// A tenant without its own login now USES the platform default, but is not
	// shown its username.
	_, out, raw = loginDo(t, s, http.MethodGet, "", tAdmin("acme"))
	if c, _ := loginUser(out); c || out["effective"] != "platform" || strings.Contains(raw, "platform-ro") {
		t.Fatalf("tenant view of the platform default = %s", raw)
	}
}

func TestBackupLoginReadOnlyUserCannotChangeIt(t *testing.T) {
	fx := cfgServer(t)
	code, out, _ := loginDo(t, fx.s, http.MethodGet, "", tViewer("acme"))
	if code != 200 || out["can_edit"] != false {
		t.Fatalf("viewer GET = %d %v", code, out)
	}
	for _, m := range []string{http.MethodPut, http.MethodDelete} {
		if code, _, _ := loginDo(t, fx.s, m, `{"username":"u","password":"p"}`, tViewer("acme")); code != http.StatusForbidden {
			t.Errorf("viewer %s = %d, want 403", m, code)
		}
	}
}

// The capture path resolves the device OWNER's login — never the caller's —
// then the platform default, then the install-time env default.
func TestBackupLoginResolutionThroughTheRealGateway(t *testing.T) {
	fx := cfgServer(t)
	s := fx.s
	gw := s.configGateway()
	acmeDev, _ := s.configLookupDevice("acme-core")
	globexDev, _ := s.configLookupDevice("globex-core")
	ctx := context.Background()

	if err := gw.CheckCredentials(ctx, globexDev); !errors.Is(err, configstore.ErrNoCredential) {
		t.Fatalf("no login anywhere: %v", err)
	}
	// "Back up now" with no login: 409 + the code, not a silent 202.
	w, _ := cfgDo(s, http.MethodPost, "/api/devices/globex-core/config/backup", globex())
	if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), configstore.CodeBackupLoginMissing) {
		t.Fatalf("backup without a login = %d %s", w.Code, w.Body.String())
	}

	if code, _, _ := loginDo(t, s, http.MethodPut, `{"username":"acme-ro","password":"p"}`, tAdmin("acme")); code != 200 {
		t.Fatal("acme PUT failed")
	}
	if err := gw.CheckCredentials(ctx, acmeDev); err != nil {
		t.Fatalf("acme's device should resolve acme's login: %v", err)
	}
	if err := gw.CheckCredentials(ctx, globexDev); !errors.Is(err, configstore.ErrNoCredential) {
		t.Fatalf("TENANT LEAK: globex's device resolved acme's login: %v", err)
	}

	// The install-time env default is the last fallback.
	t.Setenv(configstore.EnvSSHUser, "env-ro")
	t.Setenv(configstore.EnvSSHPassword, "env-pw")
	if err := gw.CheckCredentials(ctx, globexDev); err != nil {
		t.Fatalf("the env default should apply to globex: %v", err)
	}
	t.Setenv(configstore.EnvSSHUser, "")
	t.Setenv(configstore.EnvSSHPassword, "")

	if code, _, _ := loginDo(t, s, http.MethodPut, `{"username":"plat","password":"p"}`, platformOwner()); code != 200 {
		t.Fatal("platform PUT failed")
	}
	if err := gw.CheckCredentials(ctx, globexDev); err != nil {
		t.Fatalf("the platform default should apply to globex: %v", err)
	}
}

// Packet capture logs in with the SAME product-set device login (owner rule
// 2026-12-07: never .env for a customer). Proven through the real pcap gateway:
// the owner tenant's login, never another tenant's; the platform default for a
// tenant without one; the PCAP_SSH_* break-glass only when nothing is set; and
// a refusal that names the Device Logins page.
func TestDeviceLoginServesPacketCapture(t *testing.T) {
	fx := cfgServer(t)
	s := fx.s
	for _, k := range []string{pcap.EnvSSHUser, pcap.EnvSSHPassword, pcap.EnvSSHKey} {
		t.Setenv(k, "")
	}
	gw := s.pcapGateway()
	acmeDev := pcap.Device{ID: "acme-core", Address: "10.1.0.1", TenantID: "acme"}
	globexDev := pcap.Device{ID: "globex-core", Address: "10.2.0.1", TenantID: "globex"}
	ctx := context.Background()

	if _, err := gw.Credentials(ctx, globexDev); err == nil || err.Error() != configstore.NoDeviceLoginMessage {
		t.Fatalf("no login: want the Device Logins sentence, got %v", err)
	}
	if code, _, _ := loginDo(t, s, http.MethodPut, `{"username":"acme-ro","password":"p"}`, tAdmin("acme")); code != 200 {
		t.Fatal("acme PUT failed")
	}
	if cred, err := gw.Credentials(ctx, acmeDev); err != nil || cred.Username != "acme-ro" {
		t.Fatalf("acme device: %q %v", cred.Username, err)
	}
	if _, err := gw.Credentials(ctx, globexDev); err == nil {
		t.Fatal("TENANT LEAK: globex's device was given acme's login")
	}
	t.Setenv(pcap.EnvSSHUser, "tac-ro")
	t.Setenv(pcap.EnvSSHPassword, "tac-pw")
	if cred, err := gw.Credentials(ctx, globexDev); err != nil || cred.Username != "tac-ro" {
		t.Fatalf("break-glass: %q %v", cred.Username, err)
	}
	if cred, _ := gw.Credentials(ctx, acmeDev); cred.Username != "acme-ro" {
		t.Fatalf("the product login must win over the break-glass, got %q", cred.Username)
	}
	if code, _, _ := loginDo(t, s, http.MethodPut, `{"username":"plat-ro","password":"p"}`, platformOwner()); code != 200 {
		t.Fatal("platform PUT failed")
	}
	if cred, _ := gw.Credentials(ctx, globexDev); cred.Username != "plat-ro" {
		t.Fatalf("the platform default must win over the break-glass, got %q", cred.Username)
	}
}

// The login store exists whatever is switched on: a server that never built
// config backup still routes /api/config/backup-login once buildDeviceLogins ran.
func TestDeviceLoginsAreBuiltWithoutConfigBackup(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("CONFIG_BACKUP_LOGINS_FILE", dir+"/logins.json")
	roles, err := newRoleStore(dir + "/roles.json")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{roles: roles, vault: newTestVault(t)}
	if err := s.buildDeviceLogins(); err != nil {
		t.Fatalf("buildDeviceLogins: %v", err)
	}
	if s.configBackup != nil || s.configLoginAPI == nil {
		t.Fatal("the login API must exist without config backup")
	}
	if code, out, raw := loginDo(t, s, http.MethodPut, `{"username":"u","password":"p"}`, tAdmin("acme")); code != 200 || out["effective"] != "tenant" {
		t.Fatalf("PUT without config backup = %d %s", code, raw)
	}
}
