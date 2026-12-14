// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_login_correlix_isolation_test.go — the Correlix sign-in used on devices,
// from a real TACACS+ sign-in to a fake device. The password reaches a device
// only when all of it holds: the person's OWN workspace chose it, that workspace
// owns the device, an administrator confirmed the device's key, the device shows
// that key, and the browser uses HTTPS. Every refusal is proved at the device: it
// counts the passwords it was given.

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/devicekeys"
	"netops/backend/internal/devicelogin"
	"netops/backend/internal/devicessh"
	"netops/backend/internal/pcap"
	"netops/backend/models"
)

type correlixFix struct{ *onceFix }

func newCorrelixFix(t *testing.T) *correlixFix {
	t.Helper()
	f := &correlixFix{newOnceFix(t)}
	host, port := mockTacacsPassServer(t)
	f.s.tacacs = &tacacsConfigStore{cfg: &tacacsConfig{
		Enabled: true, Host: host, Port: port, TimeoutSeconds: 5, DefaultRole: RoleOperator, DefaultTenant: "acme",
	}}
	f.mode(t, "acme", devicelogin.ModeCorrelix)
	return f
}

// signIn signs in to Correlix with TACACS+.
func (f *correlixFix) signIn(t *testing.T, user, password, proto string) loginResponse {
	t.Helper()
	st, raw := f.call(t, "POST", "/api/auth/tacacs/login", "", proto, map[string]string{"username": user, "password": password})
	var lr loginResponse
	if err := json.Unmarshal([]byte(raw), &lr); st != http.StatusOK || err != nil || lr.User.AuthSource != "tacacs" {
		t.Fatalf("sign-in = %d %s", st, raw)
	}
	return lr
}

// confirm saves a key for the fake device and has an administrator vouch for it.
func (f *correlixFix) confirm(t *testing.T, tenant, fingerprint string) {
	t.Helper()
	f.s.sshHosts.check(tenant, f.dev.Host, fingerprint)
	if err := f.s.deviceKeys.Confirm(tenant, "adm", map[string]string{f.dev.Host: fingerprint}); err != nil {
		t.Fatal(err)
	}
}

func (f *correlixFix) realKey() string { return devicessh.Fingerprint(f.dev.HostKey()) }

// wantAsked opens a terminal without typing a login and proves the device got
// no password.
func (f *correlixFix) wantAsked(t *testing.T, when, token, device, says string) {
	t.Helper()
	before := f.dev.Offered()
	st, raw := f.open(t, token, device, "https", "")
	if st != http.StatusConflict || !strings.Contains(raw, codeLoginNeeded) || !strings.Contains(raw, says) {
		t.Errorf("%s: %d %s, want the login asked for (%q)", when, st, raw, says)
	}
	if n := f.dev.Offered() - before; n != 0 {
		t.Errorf("PASSWORD LEAK, %s: the device was given %d passwords", when, n)
	}
}

func TestTheCorrelixSignInOpensAConfirmedDevice(t *testing.T) {
	f := newCorrelixFix(t)
	anna := f.signIn(t, "anna", sshTestPassword, "https").Token
	f.wantAsked(t, "no key saved", anna, "dev-ssh", "fingerprint")
	f.s.sshHosts.check("acme", f.dev.Host, f.realKey())
	f.wantAsked(t, "a key nobody confirmed", anna, "dev-ssh", "fingerprint")
	f.confirm(t, "acme", f.realKey())

	if st, raw := f.open(t, anna, "dev-ssh", "https", ""); st != http.StatusCreated {
		t.Fatalf("confirmed device = %d %s", st, raw)
	}
	if n := f.dev.Offered(); n != 1 {
		t.Errorf("the device was given %d passwords, want 1", n)
	}
	st, raw := f.call(t, "GET", "/api/devices/dev-ssh/device-login", anna, "https", nil)
	if st != 200 || !strings.Contains(raw, `"username":"anna"`) || !strings.Contains(raw, `"correlix":true`) ||
		!strings.Contains(raw, `"once_per_session":false`) || strings.Contains(raw, sshTestPassword) {
		t.Errorf("device-login = %d %s", st, raw)
	}

	// The screen's "use another login" does not switch it off.
	if st, _ := f.call(t, "DELETE", "/api/devices/dev-ssh/device-login", anna, "https", nil); st != 200 {
		t.Errorf("DELETE = %d", st)
	}
	claims := sessionClaims(t, anna)
	p := pcap.Principal{Tenant: "acme", Subject: claims.Sub, Session: claims.Sid}
	dev := pcap.Device{ID: "dev-ssh", Address: f.dev.Host, TenantID: "acme"}
	cred, source, ok, err := savedCaptureLogin{f.s}.Open(p, dev)
	if err != nil || !ok || source != pcap.LoginCorrelix || cred.Username != "anna" || cred.Password != "" || cred.Ask == nil {
		t.Fatalf("capture = %q %q, carries the password: %v, %v %v", cred.Username, source, cred.Password != "", ok, err)
	}
	if pw, _, err := cred.Ask(t.Context(), "SHA256:another"); pw != "" || !errors.Is(err, devicessh.ErrKeyNotConfirmed) {
		t.Errorf("PASSWORD LEAK: released to another key (%v)", err)
	}

	correlix := 0
	for _, ev := range sshAuditEvents(t, f.s) {
		b, err := json.Marshal(ev)
		if err != nil || strings.Contains(string(b), sshTestPassword) {
			t.Fatalf("the audit record holds the password (%v)", err)
		}
		if ev.Method == "SSH_OPEN" && ev.Detail["login_source"] == pcap.LoginCorrelix {
			correlix++
		}
	}
	if correlix != 1 {
		t.Errorf("%d terminals audited as the Correlix sign-in, want 1", correlix)
	}

	// Nobody else gets it, and removing the key ends it.
	f.wantAsked(t, "a colleague with a local account", f.opToken, "dev-ssh", "cannot be used")
	if err := f.s.deviceKeys.Drop("acme", f.dev.Host); err != nil {
		t.Fatal(err)
	}
	f.wantAsked(t, "the confirmation was removed", anna, "dev-ssh", "fingerprint")
}

func TestAnotherKeyNeverGetsTheCorrelixPassword(t *testing.T) {
	f := newCorrelixFix(t)
	anna := f.signIn(t, "anna", sshTestPassword, "https").Token
	f.confirm(t, "acme", "SHA256:the-device-it-was")
	if st, _ := f.open(t, anna, "dev-ssh", "https", ""); st == http.StatusCreated || f.dev.Offered() != 0 {
		t.Errorf("an impostor = %d, given %d passwords", st, f.dev.Offered())
	}
	// Somebody removes the saved key and the impostor's is saved: still not confirmed.
	if _, err := f.s.sshHosts.forget("acme", f.dev.Host); err != nil {
		t.Fatal(err)
	}
	f.s.sshHosts.check("acme", f.dev.Host, f.realKey())
	f.wantAsked(t, "a new key under an old confirmation", anna, "dev-ssh", "fingerprint")
}

func TestTheCorrelixSignInStaysInThePersonsOwnWorkspace(t *testing.T) {
	f := newCorrelixFix(t)
	admin := login(t, f.srv, "admin", "Passw0rd!2345").Token
	if st, b := do(t, f.srv, "POST", "/api/tenants", admin, map[string]any{"name": "Globex", "slug": "globex"}); st != 201 {
		t.Fatalf("tenant: %d %s", st, b)
	}
	if err := f.s.discovery.Upsert(models.Device{ID: "dev-glx", Name: "dev-glx", Address: f.dev.Host, TenantID: "globex", Source: "manual"}); err != nil {
		t.Fatal(err)
	}
	f.mode(t, "globex", devicelogin.ModeCorrelix)
	f.confirm(t, "acme", f.realKey())
	f.confirm(t, "globex", f.realKey())
	anna := f.signIn(t, "anna", sshTestPassword, "https")
	claims := sessionClaims(t, anna.Token)

	// Even a request that did reach another workspace's device finds nothing.
	if _, ok := f.s.heldLogin(f.s.heldFor(claims.Sid, claims.Sub, "globex"), "dev-glx"); ok {
		t.Error("TENANT LEAK: the password is offered to another workspace's device")
	}
	if _, ok := f.s.heldLogin(f.s.heldFor(claims.Sid, claims.Sub, "acme"), "dev-glx"); ok {
		t.Error("TENANT LEAK: another workspace's device passes as acme's")
	}
	f.wantAsked(t, "the platform owner", admin, "dev-glx", "cannot be used")

	// The account moves to another workspace: what was held stays behind.
	if st, b := do(t, f.srv, "PUT", "/api/users/"+anna.User.ID, admin, map[string]any{"tenant_id": "globex"}); st != 200 {
		t.Fatalf("move: %d %s", st, b)
	}
	if n := f.s.heldLogins.Sweep(); n != 0 {
		t.Errorf("%d passwords held after the account moved", n)
	}
}

func TestWhenTheCorrelixPasswordIsNotKept(t *testing.T) {
	for name, c := range map[string]struct {
		mode  devicelogin.Mode
		proto string
	}{
		"the workspace asks":          {devicelogin.ModeAsk, "https"},
		"the workspace asks once":     {devicelogin.ModeSession, "https"},
		"the sign-in was not private": {devicelogin.ModeCorrelix, "http"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCorrelixFix(t)
			f.mode(t, "acme", c.mode)
			f.signIn(t, "anna", sshTestPassword, c.proto)
			if n := f.s.heldLogins.Len(); n != 0 {
				t.Fatalf("%d passwords held", n)
			}
		})
	}
	t.Run("the workspace changes its choice", func(t *testing.T) {
		f := newCorrelixFix(t)
		f.confirm(t, "acme", f.realKey())
		anna := f.signIn(t, "anna", sshTestPassword, "https").Token
		f.mode(t, "acme", devicelogin.ModeSession)
		f.wantAsked(t, "after the change", anna, "dev-ssh", "")
		if n := f.s.heldLogins.Sweep(); n != 0 {
			t.Errorf("%d passwords held", n)
		}
	})
	t.Run("sign-out", func(t *testing.T) {
		f := newCorrelixFix(t)
		anna := f.signIn(t, "anna", sshTestPassword, "https")
		if n := f.s.heldLogins.Len(); n != 1 {
			t.Fatalf("%d held after the sign-in", n)
		}
		if st, b := do(t, f.srv, "POST", "/api/auth/logout", anna.Token, map[string]any{"refresh_token": anna.RefreshToken}); st >= 300 {
			t.Fatalf("logout = %d %s", st, b)
		}
		if n := f.s.heldLogins.Len(); n != 0 {
			t.Errorf("%d held after sign-out", n)
		}
	})
}

// A device that does not know the directory password gets it once, then the
// person is asked; what they type is not kept in its place.
func TestADeviceThatRejectsTheCorrelixPassword(t *testing.T) {
	f := newCorrelixFix(t)
	f.confirm(t, "acme", f.realKey())
	anna := f.signIn(t, "anna", "directory-only", "https").Token
	if st, _ := f.open(t, anna, "dev-ssh", "https", ""); st == http.StatusCreated || f.dev.Offered() != 1 {
		t.Fatalf("rejected = %d after %d passwords, want one try", st, f.dev.Offered())
	}
	f.wantAsked(t, "after the rejection", anna, "dev-ssh", "cannot be used")
	if st, raw := f.open(t, anna, "dev-ssh", "https", sshTestPassword); st != http.StatusCreated {
		t.Fatalf("a typed login = %d %s", st, raw)
	}
	f.wantAsked(t, "after typing one", anna, "dev-ssh", "cannot be used")
}

type unreadableKV struct{ platformKV }

func (unreadableKV) Load(string) ([]byte, error) { return nil, errors.New("disk") }

// A store that cannot be read confirms nothing.
func TestUnreadableConfirmationsStopTheCorrelixSignIn(t *testing.T) {
	f := newCorrelixFix(t)
	f.confirm(t, "acme", f.realKey())
	anna := f.signIn(t, "anna", sshTestPassword, "https").Token
	var err error
	if f.s.deviceKeys, err = devicekeys.NewStore(unreadableKV{}, "k", time.Now); err != nil {
		t.Fatal(err)
	}
	f.wantAsked(t, "unreadable confirmations", anna, "dev-ssh", "fingerprint")
}

// read signs in to the fake device the way a job does, with what the job holds.
func (f *correlixFix) read(t *testing.T, l devicelogin.Login) error {
	t.Helper()
	c, err := devicessh.Connect(t.Context(), devicessh.ConnParams{Address: f.dev.Host,
		Creds:    &devicessh.Credentials{Username: l.Username, Password: l.Password, Ask: l.Ask, Port: f.dev.Port},
		HostKeys: f.s.sshHosts.policy("acme"), DialTimeout: 5 * time.Second})
	if err == nil {
		c.Close()
	}
	return err
}

// A TAC collection signs in for every command and may run for most of an hour. It
// must not outlive what allowed it.
func TestARunningJobLosesTheCorrelixSignIn(t *testing.T) {
	for name, end := range map[string]func(*testing.T, *correlixFix, loginResponse){
		"sign-out": func(t *testing.T, f *correlixFix, anna loginResponse) {
			if st, b := do(t, f.srv, "POST", "/api/auth/logout", anna.Token, map[string]any{"refresh_token": anna.RefreshToken}); st >= 300 {
				t.Fatalf("logout = %d %s", st, b)
			}
		},
		"the account is disabled": func(t *testing.T, f *correlixFix, anna loginResponse) {
			admin := login(t, f.srv, "admin", "Passw0rd!2345").Token
			if st, b := do(t, f.srv, "PUT", "/api/users/"+anna.User.ID, admin, map[string]any{"status": "disabled"}); st != 200 {
				t.Fatalf("disable = %d %s", st, b)
			}
		},
		"the workspace changes its choice": func(t *testing.T, f *correlixFix, _ loginResponse) { f.mode(t, "acme", devicelogin.ModeAsk) },
		"the confirmation is withdrawn": func(t *testing.T, f *correlixFix, _ loginResponse) {
			if err := f.s.deviceKeys.Drop("acme", f.dev.Host); err != nil {
				t.Fatal(err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newCorrelixFix(t)
			f.confirm(t, "acme", f.realKey())
			anna := f.signIn(t, "anna", sshTestPassword, "https")
			claims := sessionClaims(t, anna.Token)
			job, ok := f.s.heldLogin(f.s.heldFor(claims.Sid, claims.Sub, "acme"), "dev-ssh")
			if !ok || job.Password != "" {
				t.Fatalf("held %v, the job carries the password: %v", ok, job.Password != "")
			}
			if err := f.read(t, job); err != nil {
				t.Fatalf("first command = %v", err)
			}
			end(t, f, anna)
			before := f.dev.Offered()
			if err := f.read(t, job); !devicessh.LoginUnusable(err) || devicessh.LoginRefused(err) {
				t.Errorf("next command = %v, want the job stopped", err)
			}
			if n := f.dev.Offered() - before; n != 0 {
				t.Errorf("PASSWORD LEAK: the device was given %d more passwords", n)
			}
		})
	}
}

// A changed directory password, many devices opened at once, and devices that
// hang up instead of refusing: the account sees two failures, not ten.
func TestAChangedPasswordDoesNotLockTheAccount(t *testing.T) {
	f := newCorrelixFix(t)
	f.dev.HangUp = true
	f.confirm(t, "acme", f.realKey())
	claims := sessionClaims(t, f.signIn(t, "anna", "the-old-one", "https").Token)
	who := f.s.heldFor(claims.Sid, claims.Sub, "acme")
	var jobs []devicelogin.Login
	for i := range 10 {
		id := "dev-" + strconv.Itoa(i)
		if err := f.s.discovery.Upsert(models.Device{ID: id, Name: id, Address: f.dev.Host, TenantID: "acme", Source: "manual"}); err != nil {
			t.Fatal(err)
		}
		l, ok := f.s.heldLogin(who, id)
		if !ok {
			t.Fatalf("%s: not offered", id)
		}
		jobs = append(jobs, l)
	}
	var wg sync.WaitGroup
	for _, l := range jobs {
		wg.Go(func() {
			if err := f.read(t, l); err == nil {
				t.Error("a wrong password was accepted")
			}
		})
	}
	wg.Wait()
	if n := f.dev.Offered(); n != 2 {
		t.Errorf("%d wrong passwords reached the devices, want 2", n)
	}
	if n := f.s.heldLogins.Len(); n != 0 {
		t.Errorf("%d passwords still held", n)
	}
}
