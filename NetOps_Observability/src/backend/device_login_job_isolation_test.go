// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// device_login_job_isolation_test.go — diagnostics, TAC collection and manual
// verification use the saved device login without asking, and ask the person who
// started them when there is none (owner, 2026-12-14). Through the real router,
// gateway and collectors, against a fake device.

import (
	"encoding/json"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"netops/backend/internal/configstore"
	"netops/backend/internal/devicelogin"
	"netops/backend/internal/incident"
	"netops/backend/internal/protocoldiag"
	"netops/backend/internal/verify"
	"netops/backend/models"
)

type jobFix struct {
	*onceFix
	ran atomic.Int32 // commands the device ran, so sign-ins it accepted
}

func newJobFix(t *testing.T, mode devicelogin.Mode) *jobFix {
	t.Helper()
	pdClearEnv(t)
	t.Setenv("DATA_DIR", t.TempDir())
	t.Setenv(protocoldiag.EnvFeatureCollect, "true")
	t.Setenv("FEATURE_ACTIVE_VERIFICATION", "true")
	t.Setenv("BUS_BRIDGE_URL", "")
	f := &jobFix{onceFix: newOnceFix(t)}
	f.mode(t, "acme", mode)
	f.dev.Exec = func(_ string, ch ssh.Channel) uint32 {
		f.ran.Add(1)
		_, _ = ch.Write([]byte("Interface Status Protocol\nGi0/0 up up\n")) // best-effort: the test fails on the output
		return 0
	}
	t.Setenv(protocoldiag.EnvSSHPort, strconv.Itoa(f.dev.Port))
	t.Setenv(configstore.EnvSSHPort, strconv.Itoa(f.dev.Port))
	f.s.discovery.Upsert(models.Device{ID: "dev-ssh", Name: "dev-ssh", Address: f.dev.Host, Vendor: "cisco", OS: "Cisco IOS-XE", TenantID: "acme", Source: "manual"})
	if err := f.s.buildProtocolDiagCollector(); err != nil {
		t.Fatal(err)
	}
	return f
}

func (f *jobFix) diagnose(t *testing.T, token, proto string, extra map[string]any) (int, string) {
	t.Helper()
	body := map[string]any{"device_id": "dev-ssh", "issue_id": "ospf-neighbor-stuck"}
	for k, v := range extra {
		body[k] = v
	}
	return f.call(t, "POST", "/api/troubleshoot/protocol-diagnostics/collect", token, proto, body)
}

func typedLogin(password string) map[string]any {
	return map[string]any{"login": map[string]any{"username": "noc", "password": password}}
}

func wantAsked(t *testing.T, what string, st int, raw string) {
	t.Helper()
	if st != http.StatusConflict || !strings.Contains(raw, codeLoginNeeded) {
		t.Errorf("%s = %d %s, want the login asked for", what, st, raw)
	}
}

func TestASavedLoginIsUsedWithoutAsking(t *testing.T) {
	f := newJobFix(t, devicelogin.ModeAsk)
	st, raw := f.diagnose(t, f.opToken, "https", nil)
	wantAsked(t, "no login saved", st, raw)
	if f.ran.Load() != 0 {
		t.Fatal("the device was reached before anybody gave a login")
	}
	if _, err := f.s.configLogins.Set("acme", configstore.LoginInput{Username: "ro", Password: sshTestPassword}, "adm"); err != nil {
		t.Fatal(err)
	}
	if st, raw := f.diagnose(t, f.opToken, "https", nil); st != 200 || f.ran.Load() == 0 {
		t.Fatalf("with a saved login = %d %s (%d commands ran)", st, raw, f.ran.Load())
	}
}

func TestAJobAsksForTheLoginWhenNoneIsSaved(t *testing.T) {
	f := newJobFix(t, devicelogin.ModeAsk)
	admin := login(t, f.srv, "admin", "Passw0rd!2345").Token

	// A typed login runs the job once, and is not kept in "ask each time".
	if st, raw := f.diagnose(t, f.opToken, "https", typedLogin(sshTestPassword)); st != 200 || !strings.Contains(raw, "Gi0/0") || strings.Contains(raw, sshTestPassword) {
		t.Fatalf("typed login = %d %s", st, raw)
	}
	st, raw := f.diagnose(t, f.opToken, "https", nil)
	wantAsked(t, "the next job", st, raw)
	if st, raw := f.diagnose(t, f.opToken, "https", map[string]any{"login": map[string]any{"username": "noc"}}); st != http.StatusBadRequest {
		t.Errorf("half a login = %d %s, want 400", st, raw)
	}

	// Once per session: kept for this person in this browser session only.
	f.mode(t, "acme", devicelogin.ModeSession)
	if st, raw := f.diagnose(t, f.opToken, "https", typedLogin(sshTestPassword)); st != 200 {
		t.Fatalf("typed login = %d %s", st, raw)
	}
	if st, raw := f.diagnose(t, f.opToken, "https", nil); st != 200 || !strings.Contains(raw, "Gi0/0") {
		t.Errorf("the login typed earlier was not used: %d %s", st, raw)
	}
	for who, token := range map[string]string{
		"the same person in another browser": login(t, f.srv, "op-acme", "Passw0rd!2345").Token,
		"the platform owner":                 admin,
	} {
		st, raw := f.diagnose(t, token, "https", nil)
		wantAsked(t, "LEAK: "+who, st, raw)
	}
	st, raw = f.diagnose(t, f.opToken, "http", nil)
	wantAsked(t, "without HTTPS", st, raw)

	// Another workspace learns nothing about the device, login or not.
	if st, b := do(t, f.srv, "POST", "/api/tenants", admin, map[string]any{"name": "Globex", "slug": "globex"}); st != 201 {
		t.Fatalf("tenant: %d %s", st, b)
	}
	if st, b := do(t, f.srv, "POST", "/api/users", admin, map[string]any{"username": "op-globex", "password": "Passw0rd!2345", "role": "operator", "tenant_id": "globex"}); st != 201 {
		t.Fatalf("user: %d %s", st, b)
	}
	if st, _ := f.diagnose(t, login(t, f.srv, "op-globex", "Passw0rd!2345").Token, "https", typedLogin(sshTestPassword)); st != http.StatusNotFound {
		t.Errorf("TENANT LEAK: another workspace's device = %d, want 404", st)
	}

	sources := map[any]int{}
	for _, ev := range sshAuditEvents(t, f.s) {
		b, err := json.Marshal(ev)
		if err != nil || strings.Contains(string(b), sshTestPassword) {
			t.Fatalf("an audit record holds the password (%v)", err)
		}
		if ev.Detail["action"] == "protocol_diagnostics.collect" {
			if ev.Detail["device_login"] != "noc" {
				t.Errorf("device_login = %v", ev.Detail["device_login"])
			}
			sources[ev.Detail["login_source"]]++
		}
	}
	if sources["typed"] != 2 || sources["session"] != 1 {
		t.Errorf("audited login sources = %v", sources)
	}
}

// The collection runs after the request has ended, so the login must go with it.
func TestATACCollectionSignsInWithTheTypedLogin(t *testing.T) {
	f := newJobFix(t, devicelogin.ModeAsk)
	if err := f.s.buildTACService(); err != nil {
		t.Fatal(err)
	}
	inc := newMemIncidents()
	f.s.incidents = inc
	now := time.Now().UTC()
	inc.put(incident.Incident{ID: "inc-1", TenantID: "acme", Title: "OSPF adjacency down on dev-ssh",
		Severity: "critical", Status: "open", FirstSeenAt: now.Add(-time.Hour), LastSeenAt: now})
	escalate := func(extra map[string]any) (int, string) {
		body := map[string]any{"device_id": "dev-ssh", "class_id": "ospf-adjacency"}
		for k, v := range extra {
			body[k] = v
		}
		return f.call(t, "POST", "/api/incidents/inc-1/tac/escalate", f.opToken, "https", body)
	}
	st, raw := escalate(nil)
	wantAsked(t, "escalate", st, raw)
	if st, raw := escalate(typedLogin(sshTestPassword)); st != http.StatusAccepted {
		t.Fatalf("escalate = %d %s", st, raw)
	}
	sshEventually(t, "a command to run on the device", func() bool { return f.ran.Load() > 0 })
	if st, raw := f.call(t, "POST", "/api/incidents/inc-1/tac/collect", f.opToken, "https", map[string]any{"cancel": true}); st != 200 {
		t.Fatalf("cancel = %d %s", st, raw)
	}
	sshEventually(t, "the collection to stop", func() bool {
		st := f.s.tacService.Get("acme", "inc-1")
		return st != nil && st.Job != nil && st.Job.Status != "running"
	})
	// Collecting again asks again; a device that is down can still be escalated.
	st, raw = f.call(t, "POST", "/api/incidents/inc-1/tac/collect", f.opToken, "https", map[string]any{})
	wantAsked(t, "collect again", st, raw)
	if st, raw := escalate(map[string]any{"without_login": true}); st != http.StatusAccepted {
		t.Errorf("escalate without signing in = %d %s", st, raw)
	}
	f.s.tacService.Cancel("acme", "inc-1")
	sshEventually(t, "the second collection to stop", func() bool {
		st := f.s.tacService.Get("acme", "inc-1")
		return st != nil && st.Job != nil && st.Job.Status != "running"
	})
}

func TestManualVerificationAsksAndSparesTheAccount(t *testing.T) {
	f := newJobFix(t, devicelogin.ModeAsk)
	t.Setenv("VERIFY_CHECK_TIMEOUT_SEC", "5")
	t.Setenv("VERIFY_RUN_BUDGET_SEC", "20")
	dir := t.TempDir()
	f.s.verifyCfg = verify.NewConfigStore(filepath.Join(dir, "verify_config.json"), nil)
	f.s.verifyRuns = verify.NewRunStore(filepath.Join(dir, "verify_runs.json"))
	if _, err := f.s.verifyCfg.Set("acme", verifySettingsPatch{Enabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	row := caseRow("acme", "dev-ssh", "suspected")
	verifyFakeCH(t, map[string]map[string]any{caseA: row})
	run := func(extra map[string]any) (int, string) {
		return f.call(t, "POST", "/api/correlations/"+caseA+"/verify", f.opToken, "https", extra)
	}
	st, raw := run(map[string]any{})
	wantAsked(t, "verify", st, raw)
	if _, ok := f.s.verifyRuns.Latest("acme", caseA); ok {
		t.Error("a run was recorded although nothing started")
	}
	if st, raw := run(typedLogin(sshTestPassword)); st != http.StatusAccepted {
		t.Fatalf("verify = %d %s", st, raw)
	}
	waitVerifyDone(t, f.s, "acme", caseA)
	if f.ran.Load() == 0 {
		t.Error("no command ran with the typed login")
	}
	if n := len(f.s.resolveVerifyTargets("acme", []string{"dev-ssh"})); n != 1 {
		t.Fatalf("%d targets", n)
	}
	if f.s.resolveVerifyTargets("acme", []string{"dev-ssh"})[0].SSH != nil {
		t.Error("the typed login stayed behind for the next run")
	}
}

// A login remembered for the session is not offered again to a device that
// rejected it, also when it serves a run over several devices.
func TestAVerificationSkipsADeviceThatRejectedTheHeldLogin(t *testing.T) {
	f := newJobFix(t, devicelogin.ModeSession)
	claims := sessionClaims(t, f.opToken)
	who := devicelogin.Who{Session: claims.Sid, User: claims.Sub, Tenant: "acme"}
	if !f.s.heldLogins.Hold(who, devicelogin.Login{Username: "noc", Password: "x"}) {
		t.Fatal("not held")
	}
	for id, addr := range map[string]string{"dev-a": "198.51.100.1", "dev-b": "198.51.100.2", "dev-c": "198.51.100.3"} {
		f.s.discovery.Upsert(models.Device{ID: id, Name: id, Address: addr, Vendor: "cisco", TenantID: "acme", Source: "manual"})
		if id != "dev-c" {
			f.confirm(t, "acme", addr)
		}
	}
	f.s.heldLogins.Refused(who, "dev-b")
	lease := &devicelogin.Lease{Login: devicelogin.Login{Username: "noc", Password: "x"}, Source: "session",
		Offered: func(device string) bool { _, ok := f.s.heldLogins.Username(who, device); return ok }}
	targets := []verify.Target{
		{Device: models.Device{ID: "dev-a", Vendor: "cisco", TenantID: "acme"}},
		{Device: models.Device{ID: "dev-b", Vendor: "cisco", TenantID: "acme"}},
		{Device: models.Device{ID: "dev-g", Vendor: "cisco", TenantID: "globex"}},
		{Device: models.Device{ID: "dev-c", Vendor: "cisco", TenantID: "acme"}},
	}
	if _, err := lendVerifyLogin(targets, verify.CaseContext{}, func(string, string) (*devicelogin.Lease, error) { return lease, nil }); err != nil {
		t.Fatal(err)
	}
	if targets[0].SSH == nil || targets[1].SSH != nil {
		t.Errorf("dev-a gets the login: %v, dev-b (rejected it): %v", targets[0].SSH != nil, targets[1].SSH != nil)
	}
	if targets[3].SSH != nil {
		t.Error("the kept login was lent to a device nobody confirmed")
	}
	if targets[2].SSH != nil {
		t.Error("TENANT LEAK: the login was lent to another workspace's device")
	}
}
