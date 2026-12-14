// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_login_session_isolation_test.go — a device login typed once per session,
// through the real router against a fake device: it serves the same person in the
// same browser session on the same workspace's devices, and nobody else (§3a).

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"netops/backend/internal/devicelogin"
	"netops/backend/internal/devicessh"
	"netops/backend/internal/pcap"
	"netops/backend/internal/token"
	"netops/backend/models"
)

type onceFix struct{ *sshDevFix }

func newOnceFix(t *testing.T) *onceFix {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("CONFIG_BACKUP_LOGINS_FILE", filepath.Join(dir, "device_logins.json"))
	t.Setenv("CAPTURE_LOGINS_FILE", filepath.Join(dir, "capture_logins.json"))
	t.Setenv("DEVICE_SIGNIN_FILE", filepath.Join(dir, "signin.json"))
	t.Setenv("DEVICE_KEYS_FILE", filepath.Join(dir, "confirmed.json"))
	f := &onceFix{newSSHDevFix(t)}
	f.s.vault = newTestVault(t)
	if err := f.s.buildDeviceLogins(); err != nil {
		t.Fatal(err)
	}
	f.mode(t, "acme", devicelogin.ModeSession)
	f.confirm(t, "acme", f.dev.Host)
	return f
}

// confirm saves the fake device's key at an address and has an administrator
// confirm it.
func (f *onceFix) confirm(t *testing.T, tenant, addr string) {
	t.Helper()
	fp := ssh.FingerprintSHA256(f.dev.HostKey())
	if _, ok := f.s.sshHosts.check(tenant, addr, fp); !ok {
		t.Fatal("another key is saved for this address")
	}
	if err := f.s.deviceKeys.Confirm(tenant, "adm", map[string]string{addr: fp}); err != nil {
		t.Fatal(err)
	}
}

func (f *onceFix) mode(t *testing.T, tenant string, m devicelogin.Mode) {
	t.Helper()
	if _, err := f.s.deviceSignIn.Set(tenant, m, devicelogin.AccountCapture, "adm"); err != nil {
		t.Fatal(err)
	}
}

func (f *onceFix) call(t *testing.T, method, path, token, proto string, body any) (int, string) {
	t.Helper()
	req, err := http.NewRequest(method, f.srv.URL+path, strings.NewReader(string(sshJSON(t, body))))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("X-Forwarded-Proto", proto)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var raw json.RawMessage
	_ = json.NewDecoder(resp.Body).Decode(&raw)
	return resp.StatusCode, string(raw)
}

// open starts a terminal: with a typed password, or ("") with the held login.
func (f *onceFix) open(t *testing.T, token, device, proto, password string) (int, string) {
	t.Helper()
	st, tk := ticket(t, f.wsFix, token, device)
	if st != http.StatusOK {
		return st, ""
	}
	body := map[string]any{"ticket": tk, "port": f.dev.Port, "use_session_login": true}
	if password != "" {
		body = map[string]any{"ticket": tk, "port": f.dev.Port, "username": "noc", "password": password}
	}
	return f.call(t, "POST", "/api/devices/"+device+"/ssh/sessions", token, proto, body)
}

func TestALoginTypedOnceServesOnlyThatPersonsSession(t *testing.T) {
	f := newOnceFix(t)
	admin := login(t, f.srv, "admin", "Passw0rd!2345").Token
	if st, b := do(t, f.srv, "POST", "/api/tenants", admin, map[string]any{"name": "Globex", "slug": "globex"}); st != 201 {
		t.Fatalf("tenant: %d %s", st, b)
	}
	for user, tenant := range map[string]string{"op2-acme": "acme", "op-globex": "globex"} {
		if st, b := do(t, f.srv, "POST", "/api/users", admin, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenant,
		}); st != 201 {
			t.Fatalf("%s: %d %s", user, st, b)
		}
	}
	f.s.discovery.Upsert(models.Device{ID: "dev-glx", Name: "dev-glx", Address: f.dev.Host, TenantID: "globex", Source: "manual"})
	f.mode(t, "globex", devicelogin.ModeSession)
	f.confirm(t, "globex", f.dev.Host)

	if st, raw := f.open(t, f.opToken, "dev-ssh", "https", ""); st != http.StatusConflict || !strings.Contains(raw, codeLoginNeeded) {
		t.Fatalf("nothing typed yet = %d %s, want the login asked for", st, raw)
	}
	if st, raw := f.open(t, f.opToken, "dev-ssh", "https", sshTestPassword); st != http.StatusCreated {
		t.Fatalf("typed login = %d %s", st, raw)
	}
	if st, raw := f.open(t, f.opToken, "dev-ssh", "https", ""); st != http.StatusCreated {
		t.Fatalf("second terminal = %d %s, want no login asked", st, raw)
	}
	st, raw := f.call(t, "GET", "/api/devices/dev-ssh/device-login", f.opToken, "https", nil)
	if st != 200 || !strings.Contains(raw, `"once_per_session":true`) || !strings.Contains(raw, `"username":"noc"`) || strings.Contains(raw, sshTestPassword) {
		t.Fatalf("device-login = %d %s", st, raw)
	}

	others := map[string]string{
		"the same person in another browser": login(t, f.srv, "op-acme", "Passw0rd!2345").Token,
		"a colleague":                        login(t, f.srv, "op2-acme", "Passw0rd!2345").Token,
		"the platform owner":                 admin,
	}
	for who, token := range others {
		if st, raw := f.open(t, token, "dev-ssh", "https", ""); st != http.StatusConflict {
			t.Errorf("LEAK: %s opened a terminal with the held login: %d %s", who, st, raw)
		}
		if _, raw := f.call(t, "GET", "/api/devices/dev-ssh/device-login", token, "https", nil); strings.Contains(raw, "noc") {
			t.Errorf("LEAK: %s reads %s", who, raw)
		}
	}
	globex := login(t, f.srv, "op-globex", "Passw0rd!2345").Token
	for _, method := range []string{"GET", "DELETE"} {
		if st, _ := f.call(t, method, "/api/devices/dev-ssh/device-login?as_tenant=acme", globex, "https", nil); st != http.StatusNotFound {
			t.Errorf("TENANT LEAK: %s of another workspace's device = %d, want 404", method, st)
		}
	}
	if st, _ := f.open(t, f.opToken, "dev-ssh", "http", ""); st != http.StatusConflict {
		t.Errorf("the held login was used without HTTPS: %d", st)
	}

	// The platform owner's login typed for acme is not offered to globex.
	if st, raw := f.open(t, admin, "dev-ssh", "https", sshTestPassword); st != http.StatusCreated {
		t.Fatalf("platform owner = %d %s", st, raw)
	}
	if st, raw := f.open(t, admin, "dev-glx", "https", ""); st != http.StatusConflict {
		t.Errorf("TENANT LEAK: a login typed for acme reached globex: %d %s", st, raw)
	}

	// The audit record says whose login it was, and holds no secret.
	var session int
	for _, ev := range sshAuditEvents(t, f.s) {
		b, err := json.Marshal(ev)
		if err != nil || strings.Contains(string(b), sshTestPassword) {
			t.Fatalf("audit record leaks the password (%v)", err)
		}
		if ev.Method == "SSH_OPEN" && ev.Detail["login_source"] == pcap.LoginSession {
			session++
		}
	}
	if session != 1 {
		t.Errorf("%d terminals audited with the session login, want 1", session)
	}
}

func TestAHeldLoginEndsWithItsSession(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *onceFix, string){
		"the user forgets it": func(t *testing.T, f *onceFix, token string) {
			if st, raw := f.call(t, "DELETE", "/api/devices/dev-ssh/device-login", token, "https", nil); st != 200 || strings.Contains(raw, "noc") {
				t.Fatalf("forget = %d %s", st, raw)
			}
		},
		"the workspace asks each time again": func(t *testing.T, f *onceFix, _ string) { f.mode(t, "acme", devicelogin.ModeAsk) },
		"the session is revoked": func(t *testing.T, f *onceFix, _ string) {
			for _, sess := range f.s.sessions.List() {
				if _, err := f.s.sessions.Revoke(sess.ID); err != nil {
					t.Fatal(err)
				}
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newOnceFix(t)
			if st, raw := f.open(t, f.opToken, "dev-ssh", "https", sshTestPassword); st != http.StatusCreated {
				t.Fatalf("typed login = %d %s", st, raw)
			}
			if f.s.heldLogins.Sweep() != 1 {
				t.Fatal("the login is not held")
			}
			end(t, f, f.opToken)
			if n := f.s.heldLogins.Sweep(); n != 0 {
				t.Errorf("%d logins still in memory", n)
			}
			if st, _ := f.open(t, f.opToken, "dev-ssh", "https", ""); st == http.StatusCreated {
				t.Error("the login still opens a terminal")
			}
		})
	}
}

// Sign-out drops it at once, not at the next sweep.
func TestSignOutForgetsTheDeviceLogin(t *testing.T) {
	f := newOnceFix(t)
	me := login(t, f.srv, "op-acme", "Passw0rd!2345")
	claims := sessionClaims(t, me.Token)
	who := devicelogin.Who{Session: claims.Sid, User: claims.Sub, Tenant: "acme"}
	if !f.s.heldLogins.Hold(who, devicelogin.Login{Username: "noc", Password: "x"}) {
		t.Fatal("not held")
	}
	if st, b := do(t, f.srv, "POST", "/api/auth/logout", me.Token, map[string]any{"refresh_token": me.RefreshToken}); st >= 300 {
		t.Fatalf("logout = %d %s", st, b)
	}
	if n := f.s.heldLogins.Len(); n != 0 {
		t.Errorf("%d logins held after sign-out", n)
	}
}

func TestARejectedLoginIsNotHeldAndAHeldOneIsNotRepeated(t *testing.T) {
	f := newOnceFix(t)
	if st, _ := f.open(t, f.opToken, "dev-ssh", "https", "wrong-password"); st == http.StatusCreated {
		t.Fatal("the device accepted a wrong password")
	}
	if f.s.heldLogins.Sweep() != 0 {
		t.Fatal("a login the device rejected is held")
	}
	claims := sessionClaims(t, f.opToken)
	who := devicelogin.Who{Session: claims.Sid, User: claims.Sub, Tenant: "acme"}
	f.s.heldLogins.Hold(who, devicelogin.Login{Username: "noc", Password: "expired-password"})
	if st, _ := f.open(t, f.opToken, "dev-ssh", "https", ""); st == http.StatusCreated || st == http.StatusConflict {
		t.Fatalf("a held login the device rejects = %d", st)
	}
	if st, raw := f.open(t, f.opToken, "dev-ssh", "https", ""); st != http.StatusConflict {
		t.Errorf("the rejected login was offered again: %d %s", st, raw)
	}
}

func sessionClaims(t *testing.T, tok string) jwtClaims {
	t.Helper()
	claims, err := token.Verify(tok, jwtSecret())
	if err != nil {
		t.Fatal(err)
	}
	return claims
}

// A capture uses and leaves behind the same held login as Connect.
func TestCapturesShareTheHeldLogin(t *testing.T) {
	f := newOnceFix(t)
	claims := sessionClaims(t, f.opToken)
	p := pcap.Principal{Tenant: "acme", Subject: claims.Sub, Session: claims.Sid}
	dev := pcap.Device{ID: "dev-ssh", TenantID: "acme"}
	c, typed := savedCaptureLogin{f.s}, pcap.Credential{Username: "noc", Password: "pw"}

	c.SignedIn(p, dev, typed, pcap.LoginTyped, errors.New("no route to host"))
	if _, _, ok := c.Name(p, dev); ok {
		t.Fatal("a login no device accepted is held")
	}
	c.SignedIn(p, dev, typed, pcap.LoginTyped, nil)
	if got, source, ok, err := c.Open(p, dev); err != nil || !ok || got != typed || source != pcap.LoginSession {
		t.Fatalf("Open = %v %q %v %v", got.Username, source, ok, err)
	}
	if _, _, ok := c.Name(pcap.Principal{Tenant: "acme", Subject: claims.Sub}, dev); ok {
		t.Error("a caller without a browser session reached the login")
	}
	c.SignedIn(p, dev, typed, pcap.LoginSession, pcap.ErrLoginRefused)
	if _, _, ok := c.Name(p, dev); ok {
		t.Error("the device that rejected it is offered it again")
	}
	// A device that ends the connection on the password has rejected it too.
	c.SignedIn(p, dev, typed, pcap.LoginTyped, nil)
	c.SignedIn(p, dev, typed, pcap.LoginSession, fmt.Errorf("ssh handshake: EOF: %w", devicessh.ErrNotAccepted))
	if _, _, ok := c.Name(p, dev); ok {
		t.Error("the device that hung up on it is offered it again")
	}
}

// A kept login goes to a device by itself only once an administrator of that
// workspace confirmed the key the device shows now.
func TestAKeptLoginWaitsForAConfirmedDevice(t *testing.T) {
	f := newOnceFix(t)
	if st, raw := f.open(t, f.opToken, "dev-ssh", "https", sshTestPassword); st != http.StatusCreated {
		t.Fatalf("typed login = %d %s", st, raw)
	}
	asked := func(when string) {
		t.Helper()
		st, raw := f.open(t, f.opToken, "dev-ssh", "https", "")
		if st != http.StatusConflict || !strings.Contains(raw, codeLoginNeeded) || !strings.Contains(raw, "has not confirmed") {
			t.Errorf("%s = %d %s, want the login asked for and the reason", when, st, raw)
		}
		if _, raw := f.call(t, "GET", "/api/devices/dev-ssh/device-login", f.opToken, "https", nil); strings.Contains(raw, "noc") {
			t.Errorf("%s: the screen still offers the kept login: %s", when, raw)
		}
	}
	if err := f.s.deviceKeys.Drop("acme", f.dev.Host); err != nil {
		t.Fatal(err)
	}
	asked("not confirmed")
	f.confirm(t, "globex", f.dev.Host) // the same address, another workspace's word
	asked("confirmed by another workspace only")
	if err := f.s.deviceKeys.Confirm("acme", "adm", map[string]string{f.dev.Host: "SHA256:older"}); err != nil {
		t.Fatal(err)
	}
	asked("confirmed with another key")
	if st, raw := f.open(t, f.opToken, "dev-ssh", "https", sshTestPassword); st != http.StatusCreated {
		t.Errorf("a typed login on an unconfirmed device = %d %s, want it to work", st, raw)
	}
	f.confirm(t, "acme", f.dev.Host)
	if st, raw := f.open(t, f.opToken, "dev-ssh", "https", ""); st != http.StatusCreated {
		t.Errorf("confirmed = %d %s", st, raw)
	}
}
