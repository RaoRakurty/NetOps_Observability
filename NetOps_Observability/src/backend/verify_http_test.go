// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// verify_http_test.go — Active Verification isolation + gating (§3a rule 5):
// cross-tenant verify → 404, tenant opt-in flag respected, settings tenant-
// scoped with secrets write-only, per-tenant rate limit, auto-trigger cooldown
// dedupe. ClickHouse is faked with an httptest server that honors tenant_scope
// exactly like the row-policy + scope injection do in production.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/configstore"
	"netops/backend/internal/ratelimit"
	"netops/backend/models"

	"netops/backend/internal/verify"
)

const (
	caseA = "11111111-1111-1111-1111-111111111111"
	caseB = "22222222-2222-2222-2222-222222222222"
)

// fakeCH serves chSelect POSTs. A case row is visible only when the request's
// tenant_scope matches its tenant (or __all__) — the production isolation
// contract, reproduced faithfully.
func verifyFakeCH(t *testing.T, rows map[string]map[string]any) {
	t.Helper()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		sql := string(body)
		scope := r.URL.Query().Get("tenant_scope")
		var data []map[string]any
		if strings.Contains(sql, "verdict_tier = 'suspected'") {
			for id, row := range rows {
				if scope == row["tenant_id"] && row["verdict"] == "suspected" {
					data = append(data, map[string]any{"cid": id, "affected": row["affected"]})
				}
			}
		} else {
			for id, row := range rows {
				if strings.Contains(sql, id) && (scope == "__all__" || scope == row["tenant_id"]) {
					data = append(data, row)
				}
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": data})
	})
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	t.Setenv("CLICKHOUSE_URL", srv.URL)
}

type verifyFixture struct {
	tenantID string
	token    string
	admin    string // tenant-scoped admin token
}

// setupVerifyServer builds the shared harness plus the verification stores,
// two tenants (each with an operator + a tenant admin), and one discovered
// device per tenant.
func setupVerifyServer(t *testing.T) (*httptest.Server, *server, map[string]*verifyFixture) {
	t.Helper()
	srv, s := newTestServerState(t)
	dir := t.TempDir()
	s.verifyCfg = verify.NewConfigStore(filepath.Join(dir, "verify_config.json"), nil)
	t.Setenv("CONFIG_BACKUP_LOGINS_FILE", filepath.Join(dir, "device_logins.json"))
	t.Setenv(configstore.EnvSSHUser, "")
	s.vault = newTestVault(t)
	if err := s.buildDeviceLogins(); err != nil {
		t.Fatal(err)
	}
	s.verifyRuns = verify.NewRunStore(filepath.Join(dir, "verify_runs.json"))
	s.verifyLimiter = ratelimit.New()

	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	fix := map[string]*verifyFixture{}
	for _, name := range []string{"A", "B"} {
		st, b := do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Tenant " + name})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, b)
		}
		tenantID := idOf(t, b)
		op := "op-" + name
		if st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": op, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenantID,
		}); st != 201 {
			t.Fatalf("create user %s: %d %s", op, st, b)
		}
		ta := "adm-" + name
		if st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": ta, "password": "Passw0rd!2345", "role": "admin", "tenant_id": tenantID,
		}); st != 201 {
			t.Fatalf("create admin %s: %d %s", ta, st, b)
		}
		fix[name] = &verifyFixture{
			tenantID: tenantID,
			token:    login(t, srv, op, "Passw0rd!2345").Token,
			admin:    login(t, srv, ta, "Passw0rd!2345").Token,
		}
		s.discovery.Upsert(models.Device{
			ID: "dev-" + name, Name: "edge-" + name, Address: "127.0.0.1",
			Vendor: "cisco", TenantID: tenantID, Source: "test", LastSeen: time.Now(),
		})
	}
	return srv, s, fix
}

// waitVerifyDone blocks until the case's latest run completes, so the async
// run goroutine (which persists into the test's TempDir) cannot race the test
// cleanup. Bounded: fails the test rather than hanging.
func waitVerifyDone(t *testing.T, s *server, tenant, caseID string) {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		if rec, ok := s.verifyRuns.Latest(tenant, caseID); ok && rec.Status == "completed" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("verification run did not complete in time")
}

func caseRow(tenant, device, verdict string) map[string]any {
	return map[string]any{
		"tenant_id": tenant,
		"state":     "open",
		"verdict":   verdict,
		"affected":  fmt.Sprintf(`{"devices":[%q],"paths":[]}`, device),
	}
}

func TestVerifyCrossTenantIsolation(t *testing.T) {
	t.Setenv("FEATURE_ACTIVE_VERIFICATION", "true")
	t.Setenv("BUS_BRIDGE_URL", "") // emit no-op in tests
	t.Setenv("VERIFY_CHECK_TIMEOUT_SEC", "1")
	t.Setenv("VERIFY_RUN_BUDGET_SEC", "10")
	srv, s, fix := setupVerifyServer(t)
	verifyFakeCH(t, map[string]map[string]any{
		caseA: caseRow(fix["A"].tenantID, "dev-A", "suspected"),
		caseB: caseRow(fix["B"].tenantID, "dev-B", "suspected"),
	})
	// tenant A opts in
	if _, err := s.verifyCfg.Set(fix["A"].tenantID, verifySettingsPatch{Enabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}

	// B cannot see or trigger A's case — 404, never 403 (id must not leak)
	if st, _ := do(t, srv, "GET", "/api/correlations/"+caseA+"/verify", fix["B"].token, nil); st != 404 {
		t.Fatalf("cross-tenant GET verify: want 404, got %d", st)
	}
	if st, _ := do(t, srv, "POST", "/api/correlations/"+caseA+"/verify", fix["B"].token, nil); st != 404 {
		t.Fatalf("cross-tenant POST verify: want 404, got %d", st)
	}

	// A can trigger its own case
	st, b := do(t, srv, "POST", "/api/correlations/"+caseA+"/verify", fix["A"].token, map[string]any{"without_login": true})
	if st != 202 {
		t.Fatalf("own-tenant POST verify: want 202, got %d %s", st, b)
	}
	var resp struct {
		RunID   string   `json:"run_id"`
		Devices []string `json:"devices"`
	}
	if err := json.Unmarshal(b, &resp); err != nil || resp.RunID == "" {
		t.Fatalf("bad verify response: %s", b)
	}
	if len(resp.Devices) != 1 || resp.Devices[0] != "dev-A" {
		t.Fatalf("must resolve only tenant A's device: %+v", resp.Devices)
	}

	// GET shows the run to A…
	if st, b = do(t, srv, "GET", "/api/correlations/"+caseA+"/verify", fix["A"].token, nil); st != 200 ||
		!strings.Contains(string(b), resp.RunID) {
		t.Fatalf("own-tenant GET verify: %d %s", st, b)
	}
	// …and still 404 to B.
	if st, _ = do(t, srv, "GET", "/api/correlations/"+caseA+"/verify", fix["B"].token, nil); st != 404 {
		t.Fatalf("cross-tenant GET after run: want 404, got %d", st)
	}
	waitVerifyDone(t, s, fix["A"].tenantID, caseA)
}

func TestVerifyTenantFlagRespectedAndFeatureGate(t *testing.T) {
	t.Setenv("BUS_BRIDGE_URL", "")
	srv, _, fix := setupVerifyServer(t)
	verifyFakeCH(t, map[string]map[string]any{
		caseA: caseRow(fix["A"].tenantID, "dev-A", "suspected"),
	})

	// Global feature OFF → the subresource does not exist (404, undisclosed).
	t.Setenv("FEATURE_ACTIVE_VERIFICATION", "")
	if st, _ := do(t, srv, "POST", "/api/correlations/"+caseA+"/verify", fix["A"].token, nil); st != 404 {
		t.Fatalf("feature off: want 404, got %d", st)
	}

	// Feature ON but tenant NOT opted in → 403 with guidance.
	t.Setenv("FEATURE_ACTIVE_VERIFICATION", "true")
	st, b := do(t, srv, "POST", "/api/correlations/"+caseA+"/verify", fix["A"].token, nil)
	if st != 403 || !strings.Contains(string(b), "not enabled") {
		t.Fatalf("tenant flag off: want 403, got %d %s", st, b)
	}
}

func TestVerifySettingsTenantScopedAndSecretsWriteOnly(t *testing.T) {
	t.Setenv("FEATURE_ACTIVE_VERIFICATION", "true")
	srv, _, fix := setupVerifyServer(t)

	// operator (non-admin) cannot write settings
	if st, _ := do(t, srv, "PUT", "/api/settings/verification", fix["A"].token,
		map[string]any{"enabled": true}); st != 403 {
		t.Fatalf("operator PUT settings: want 403, got %d", st)
	}
	type settings struct {
		Enabled       bool   `json:"enabled"`
		SSHConfigured bool   `json:"ssh_configured"`
		SSHUser       string `json:"ssh_user"`
		DeviceLogin   bool   `json:"device_login"`
	}
	call := func(method, token string, in map[string]any, want int) settings {
		t.Helper()
		st, b := do(t, srv, method, "/api/settings/verification", token, in)
		if st != want {
			t.Fatalf("%s settings: %d %s, want %d", method, st, b, want)
		}
		if strings.Contains(string(b), "s3cret") {
			t.Fatalf("the settings answer carries a secret: %s", b)
		}
		var v settings
		if st == 200 {
			if err := json.Unmarshal(b, &v); err != nil {
				t.Fatal(err)
			}
		}
		return v
	}
	a, b := fix["A"], fix["B"]
	if v := call("PUT", a.admin, map[string]any{"enabled": true}, 200); !v.Enabled || v.DeviceLogin {
		t.Fatalf("A after opting in with no device login: %+v", v)
	}
	// A login is set in ONE place. Accepting it here and dropping it would tell
	// the caller it was saved.
	for _, field := range []string{"ssh_user", "ssh_password", "ssh_private_key", "ssh_passphrase", "ssh_port"} {
		call("PUT", a.admin, map[string]any{field: "s3cret-x"}, 400)
	}
	if v := call("GET", b.admin, nil, 200); v.Enabled {
		t.Fatal("tenant B inherited A's opt-in")
	}
}

// Verification signs in with the device login of the device's owner, never with
// another tenant's; a login saved here before that keeps working until removed.
func TestVerifyUsesTheOwnersDeviceLogin(t *testing.T) {
	srv, s, fix := setupVerifyServer(t)
	a, b := fix["A"], fix["B"]
	login := func(f *verifyFixture, dev string) string {
		t.Helper()
		targets := s.resolveVerifyTargets(f.tenantID, []string{dev})
		if len(targets) != 1 {
			t.Fatalf("%s: %d targets", dev, len(targets))
		}
		if targets[0].SSH == nil {
			return ""
		}
		return targets[0].SSH.User + ":" + targets[0].SSH.Password
	}
	if got := login(a, "dev-A"); got != "" {
		t.Fatalf("a login appeared from nowhere: %q", got)
	}
	if _, err := s.configLogins.Set(a.tenantID, configstore.LoginInput{Username: "ro-a", Password: "pa"}, "t"); err != nil {
		t.Fatal(err)
	}
	if got := login(a, "dev-A"); got != "ro-a:pa" {
		t.Errorf("A signs in as %q, want its device login", got)
	}
	if got := login(b, "dev-B"); got != "" {
		t.Errorf("TENANT LEAK: B signs in as %q", got)
	}
	if got := s.resolveVerifyTargets(b.tenantID, []string{"dev-A"}); len(got) != 0 {
		t.Errorf("B's run targets A's device: %+v", got)
	}

	// A login saved for verification before the device login existed.
	path := filepath.Join(t.TempDir(), "verify_config.json")
	older := fmt.Sprintf(`{%q:{"enabled":true,"ssh_user":"old-ro","ssh_password":"po","ssh_port":2222}}`, a.tenantID)
	if err := os.WriteFile(path, []byte(older), 0o600); err != nil {
		t.Fatal(err)
	}
	s.verifyCfg = verify.NewConfigStore(path, nil)
	if got := login(a, "dev-A"); got != "old-ro:po" {
		t.Errorf("the account changed on upgrade: %q", got)
	}
	st, body := do(t, srv, "PUT", "/api/settings/verification", a.admin, map[string]any{"clear_ssh": true})
	if st != 200 || strings.Contains(string(body), `"ssh_configured":true`) || !strings.Contains(string(body), `"device_login":true`) {
		t.Fatalf("removing the old login: %d %s", st, body)
	}
	if got := login(a, "dev-A"); got != "ro-a:pa" {
		t.Errorf("after removal A signs in as %q, want the device login", got)
	}
	if !s.verifyCfg.Get(a.tenantID).Enabled {
		t.Error("removing the login also switched verification off")
	}
}

func TestVerifyManualRateLimited(t *testing.T) {
	t.Setenv("FEATURE_ACTIVE_VERIFICATION", "true")
	t.Setenv("VERIFY_RATE_PER_MIN", "1")
	t.Setenv("BUS_BRIDGE_URL", "")
	t.Setenv("VERIFY_CHECK_TIMEOUT_SEC", "1")
	t.Setenv("VERIFY_RUN_BUDGET_SEC", "10")
	srv, s, fix := setupVerifyServer(t)
	verifyFakeCH(t, map[string]map[string]any{
		caseA: caseRow(fix["A"].tenantID, "dev-A", "suspected"),
	})
	if _, err := s.verifyCfg.Set(fix["A"].tenantID, verifySettingsPatch{Enabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}
	if st, b := do(t, srv, "POST", "/api/correlations/"+caseA+"/verify", fix["A"].token, map[string]any{"without_login": true}); st != 202 {
		t.Fatalf("first verify: want 202, got %d %s", st, b)
	}
	if st, _ := do(t, srv, "POST", "/api/correlations/"+caseA+"/verify", fix["A"].token, map[string]any{"without_login": true}); st != 429 {
		t.Fatalf("second verify inside the window: want 429, got %d", st)
	}
	waitVerifyDone(t, s, fix["A"].tenantID, caseA)

	// The status flip is the run's COMMIT POINT: once a reader observes
	// "completed", every completion side effect — the audit record above all —
	// must already have landed. The old order (store Put first, audit after)
	// left a window where the run claimed completed with no audit trail, and
	// the trailing audit append raced test teardown (CI -race, 2026-08-13:
	// "TempDir RemoveAll cleanup: directory not empty").
	events, err := s.audit.List(fix["A"].tenantID, false, auditQuery{Limit: 50})
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	found := false
	for _, ev := range events {
		if ev.Method == "VERIFY_RUN" && ev.Detail["action"] == "active_verification_complete" {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("run observed as completed but its completion audit record has not landed — the status flip must be the last side effect")
	}
}

func TestVerifyTriggerCooldownDedupe(t *testing.T) {
	t.Setenv("FEATURE_ACTIVE_VERIFICATION", "true")
	t.Setenv("BUS_BRIDGE_URL", "")
	t.Setenv("VERIFY_CHECK_TIMEOUT_SEC", "1")
	t.Setenv("VERIFY_RUN_BUDGET_SEC", "10")
	_, s, fix := setupVerifyServer(t)
	verifyFakeCH(t, map[string]map[string]any{
		caseA: caseRow(fix["A"].tenantID, "dev-A", "suspected"),
	})
	if _, err := s.verifyCfg.Set(fix["A"].tenantID, verifySettingsPatch{Enabled: boolPtr(true)}); err != nil {
		t.Fatal(err)
	}

	// A recent run exists → the tick must NOT launch another (cooldown dedupe).
	s.verifyRuns.Put(verifyRunRecord{
		RunID: "recent", TenantID: fix["A"].tenantID, CorrelationID: caseA,
		Trigger: "auto", Actor: "system:verify", StartedAt: time.Now().UTC(),
		Status: "completed",
	})
	s.verifyTickOnce(t.Context())
	if rec, _ := s.verifyRuns.Latest(fix["A"].tenantID, caseA); rec.RunID != "recent" {
		t.Fatalf("cooldown violated: new run %s launched", rec.RunID)
	}

	// Backdate the run beyond the cooldown → the tick launches a fresh one.
	s.verifyRuns.Put(verifyRunRecord{
		RunID: "old", TenantID: fix["A"].tenantID, CorrelationID: caseA,
		Trigger: "auto", Actor: "system:verify",
		StartedAt: time.Now().UTC().Add(-2 * verifyCooldown()),
		Status:    "completed",
	})
	s.verifyTickOnce(t.Context())
	rec, ok := s.verifyRuns.Latest(fix["A"].tenantID, caseA)
	if !ok || rec.RunID == "old" {
		t.Fatal("cooled-down case must get a fresh auto run")
	}
	if rec.Trigger != "auto" || rec.Actor != "system:verify" {
		t.Fatalf("auto run attribution: %+v", rec)
	}
	waitVerifyDone(t, s, fix["A"].tenantID, caseA)
}

func boolPtr(b bool) *bool { return &b }
