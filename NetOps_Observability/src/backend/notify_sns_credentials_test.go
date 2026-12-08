// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// notify_sns_credentials_test.go — the Amazon SNS AWS keys moved from .env into
// the product (owner rule 2026-12-07: a customer never puts a credential in
// .env). These tests pin the contract:
//
//   - a key pair saved in the UI is what the sender signs with; the process
//     environment is only the hidden fallback when nothing is saved;
//   - the keys are write-only and never appear in any response, log line,
//     audit row, or on disk in the clear;
//   - the surface stays platform-owner only (§3a rule 3) — a tenant admin
//     cannot set the platform's paging credential;
//   - with sealing dormant, a key is REFUSED rather than stored in plaintext.
//
// Fixtures are built at run time: no key-shaped literal is committed
// (gitleaks scans full history).

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"

	"netops/backend/models"
	"netops/backend/notify"
)

const snsTestARN = "arn:aws:sns:us-east-1:123456789012:correlix-alerts"

// snsUIKeys / snsEnvKeys are two distinguishable key pairs, built at run time.
func snsUIKeys() (ak, sk, tok string) {
	return "UI" + strings.Repeat("Q", 18), strings.Repeat("u", 20) + strings.Repeat("U", 20), strings.Repeat("t", 64)
}

func snsEnvKeys() (ak, sk string) {
	return "EN" + strings.Repeat("V", 18), strings.Repeat("e", 20) + strings.Repeat("E", 20)
}

// newSealedSNSServer is the G10 notify server with an ACTIVE vault, so a
// credential PUT is accepted.
func newSealedSNSServer(t *testing.T) (*httptest.Server, *server) {
	t.Helper()
	srv, s := newG10NotifyServer(t)
	s.vault = newTestVault(t)
	return srv, s
}

func putSNSKeys(t *testing.T, srv *httptest.Server, tok string, extra map[string]any) (int, []byte) {
	t.Helper()
	ak, sk, st := snsUIKeys()
	body := map[string]any{
		"enabled": true, "topic_arn": snsTestARN,
		"access_key_id": ak, "secret_access_key": sk, "session_token": st,
	}
	for k, v := range extra {
		body[k] = v
	}
	return do(t, srv, "PUT", "/api/notify/sns", tok, body)
}

func assertNoSNSSecret(t *testing.T, where, text string) {
	t.Helper()
	uak, usk, utok := snsUIKeys()
	eak, esk := snsEnvKeys()
	for _, v := range []string{uak, usk, utok, eak, esk} {
		if strings.Contains(text, v) {
			t.Fatalf("%s carries an AWS credential value (%.4s…):\n%s", where, v, text)
		}
	}
}

// The saved pair wins over the environment, for every sender: the alert
// channel, the delivery test and the tenant SMS lane all resolve through
// snsCredentialsFor.
func TestSNSSavedKeysWinOverTheEnvironment(t *testing.T) {
	eak, esk := snsEnvKeys()
	t.Setenv("AWS_ACCESS_KEY_ID", eak)
	t.Setenv("AWS_SECRET_ACCESS_KEY", esk)
	t.Setenv("AWS_SESSION_TOKEN", "")
	srv, s := newSealedSNSServer(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	// Before anything is saved, the env pair is the (hidden) fallback.
	if cred, src := snsCredentialsFor(s.notifyCfg.cfg.SNS); src != snsCredSourceFallback || cred.AccessKeyID != eak {
		t.Fatalf("with nothing saved the env fallback must apply: src=%q", src)
	}
	if st, b := putSNSKeys(t, srv, admin, nil); st != 200 {
		t.Fatalf("PUT keys: %d %s", st, b)
	}
	uak, usk, utok := snsUIKeys()
	cred, src := snsCredentialsFor(s.notifyCfg.cfg.SNS)
	if src != snsCredSourceSaved || cred.AccessKeyID != uak || cred.SecretAccessKey != usk || cred.SessionToken != utok {
		t.Fatalf("the saved pair must win over env: src=%q ak-is-ui=%v", src, cred.AccessKeyID == uak)
	}

	// End to end: the tenant SMS lane (the provider main.go wires) signs with
	// the SAVED key — proven by the SigV4 Credential the fake SNS receives.
	// The fake listens on loopback, which the SSRF guard refuses by default.
	t.Setenv("SSRF_ALLOW_PRIVATE", "true")
	var mu sync.Mutex
	var auths, tokens []string
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		auths = append(auths, r.Header.Get("Authorization"))
		tokens = append(tokens, r.Header.Get("X-Amz-Security-Token"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(fake.Close)
	senders := notify.NewTenantContactSenders(notify.TenantContactProviders{
		SNS: s.notifyCfg.snsProvider, SNSEndpoint: fake.URL + "/",
	})
	if err := senders.Build("acme", notify.TenantLane{System: notify.TenantLaneSMS, Targets: []string{"+14155550100"}}).
		Send(models.Alert{Rule: "LinkDown", Severity: "critical", Summary: "edge-1 down"}); err != nil {
		t.Fatalf("tenant SMS send: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(auths) != 1 || !strings.Contains(auths[0], "Credential="+uak+"/") || strings.Contains(auths[0], eak) {
		t.Fatalf("the sender did not sign with the saved key: %v", auths)
	}
	if tokens[0] != utok {
		t.Fatal("the saved session token was not sent")
	}

	// The integration posture follows the saved pair too.
	if !s.notifyCfg.snsReady() {
		t.Fatal("snsReady must count a pair saved in the UI")
	}
}

// Write-only semantics: an omitted credential keeps the stored pair; a partial
// pair is refused; clear_credentials removes it and the env fallback returns.
func TestSNSKeysAreWriteOnlyAndReplacedAsAPair(t *testing.T) {
	eak, esk := snsEnvKeys()
	t.Setenv("AWS_ACCESS_KEY_ID", eak)
	t.Setenv("AWS_SECRET_ACCESS_KEY", esk)
	srv, s := newSealedSNSServer(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	uak, _, _ := snsUIKeys()

	if st, b := putSNSKeys(t, srv, admin, nil); st != 200 {
		t.Fatalf("PUT keys: %d %s", st, b)
	}
	// A later PUT that only changes the destination keeps the keys.
	st, b := do(t, srv, "PUT", "/api/notify/sns", admin, map[string]any{
		"enabled": true, "topic_arn": snsTestARN, "phone_numbers": "+14155550123"})
	if st != 200 {
		t.Fatalf("PUT without keys: %d %s", st, b)
	}
	if s.notifyCfg.cfg.SNS.AccessKeyID != uak {
		t.Fatal("a PUT that omits the keys must keep the stored pair")
	}
	var view map[string]any
	if err := json.Unmarshal(b, &view); err != nil {
		t.Fatal(err)
	}
	if view["access_key_set"] != true || view["secret_key_set"] != true || view["session_token_set"] != true ||
		view["credentials_source"] != snsCredSourceSaved || view["credentials_set"] != true {
		t.Fatalf("the view must report the saved pair as booleans: %s", b)
	}

	// Half a pair, or a session token on its own, is refused and changes nothing.
	for _, partial := range []map[string]any{
		{"access_key_id": "NEW" + strings.Repeat("K", 17)},
		{"secret_access_key": strings.Repeat("n", 40)},
		{"session_token": strings.Repeat("n", 40)},
	} {
		in := map[string]any{"enabled": true, "topic_arn": snsTestARN}
		for k, v := range partial {
			in[k] = v
		}
		if st, b := do(t, srv, "PUT", "/api/notify/sns", admin, in); st != 400 {
			t.Errorf("partial credential %v = %d, want 400 (%s)", partial, st, b)
		}
	}
	if s.notifyCfg.cfg.SNS.AccessKeyID != uak {
		t.Fatal("a refused PUT must not touch the stored pair")
	}
	// Asking to clear AND supplying keys is ambiguous.
	if st, b := putSNSKeys(t, srv, admin, map[string]any{"clear_credentials": true}); st != 400 {
		t.Fatalf("clear + new keys = %d, want 400 (%s)", st, b)
	}

	// Clearing removes the pair; the env fallback applies again.
	st, b = do(t, srv, "PUT", "/api/notify/sns", admin, map[string]any{
		"enabled": true, "topic_arn": snsTestARN, "clear_credentials": true})
	if st != 200 {
		t.Fatalf("clear: %d %s", st, b)
	}
	c := s.notifyCfg.cfg.SNS
	if c.AccessKeyID != "" || c.SecretAccessKey != "" || c.SessionToken != "" {
		t.Fatal("clear_credentials must remove the whole saved pair")
	}
	if !strings.Contains(string(b), `"credentials_source":"fallback"`) || !strings.Contains(string(b), `"access_key_set":false`) {
		t.Fatalf("after clearing, the env fallback is the source: %s", b)
	}
}

// No response, log line, audit row or stored byte carries a key value.
func TestSNSKeysNeverReachAResponseLogAuditOrDisk(t *testing.T) {
	eak, esk := snsEnvKeys()
	t.Setenv("AWS_ACCESS_KEY_ID", eak)
	t.Setenv("AWS_SECRET_ACCESS_KEY", esk)
	srv, s := newTestServerState(t) // carries withAudit + a real audit store
	dir := t.TempDir()
	s.vault = newTestVault(t)
	s.notifyCfg = newNotifyConfigStore(filepath.Join(dir, "notify.json"), s)
	logs := captureLogs(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	st, putBody := putSNSKeys(t, srv, admin, nil)
	if st != 200 {
		t.Fatalf("PUT keys: %d %s", st, putBody)
	}
	assertNoSNSSecret(t, "PUT response", string(putBody))
	_, getBody := do(t, srv, "GET", "/api/notify/sns", admin, nil)
	assertNoSNSSecret(t, "GET response", string(getBody))
	_, credBody := do(t, srv, "GET", "/api/credentials", admin, nil)
	assertNoSNSSecret(t, "GET /api/credentials", string(credBody))
	// A refused PUT (validation) must not echo the value either.
	_, badBody := do(t, srv, "PUT", "/api/notify/sns", admin, map[string]any{
		"enabled": true, "topic_arn": snsTestARN, "access_key_id": "lower" + strings.Repeat("q", 15),
		"secret_access_key": strings.Repeat("u", 20) + strings.Repeat("U", 20)})
	assertNoSNSSecret(t, "400 response", string(badBody))

	// Logs: the change is observable, the value is not.
	var all strings.Builder
	saw := false
	for _, l := range logs() {
		fmt.Fprintf(&all, "%s %s %s %v\n", l.level, l.component, l.msg, l.fields)
		if l.component == "notify.config" && strings.Contains(l.msg, "AWS access keys saved") {
			saw = true
		}
	}
	assertNoSNSSecret(t, "log output", all.String())
	if !saw {
		t.Errorf("saving the keys must be logged (without the value):\n%s", all.String())
	}

	// Audit rows: the PUT is recorded, with no value.
	events, err := s.audit.List("", true, auditQuery{})
	if err != nil {
		t.Fatal(err)
	}
	rows, _ := json.Marshal(events)
	if !strings.Contains(string(rows), "/api/notify/sns") {
		t.Errorf("the credential PUT must be audited: %s", rows)
	}
	assertNoSNSSecret(t, "audit trail", string(rows))

	// Disk: sealed, and the reopened store opens it back to the saved pair.
	raw, err := os.ReadFile(filepath.Join(dir, "notify.json"))
	if err != nil {
		t.Fatal(err)
	}
	assertNoSNSSecret(t, "notify.json at rest", string(raw))
	if !regexp.MustCompile(`"secret_access_key":\s*"v1:`).Match(raw) {
		t.Fatalf("the secret must be stored sealed (vault ciphertext):\n%s", raw)
	}
	reopened := newNotifyConfigStore(filepath.Join(dir, "notify.json"), s)
	uak, usk, utok := snsUIKeys()
	if c := reopened.cfg.SNS; c.AccessKeyID != uak || c.SecretAccessKey != usk || c.SessionToken != utok {
		t.Fatal("the sealed pair did not open back to the saved values")
	}
}

// §3a rule 3: the SNS credential is platform-global plumbing. A tenant/org
// admin (full administration:admin in its own scope) cannot set it, read it,
// or clear it.
func TestSNSKeysArePlatformOwnerOnly(t *testing.T) {
	srv, s := newTestServerState(t)
	s.vault = newTestVault(t)
	s.notifyCfg = newNotifyConfigStore(filepath.Join(t.TempDir(), "notify.json"), s)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	if st, _ := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Acme Corp"}); st != 201 {
		t.Fatal("create org")
	}
	if st, _ := do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Acme Prod", "org_id": "acme-corp"}); st != 201 {
		t.Fatal("create tenant")
	}
	for _, u := range []struct{ name, role string }{{"snsorg", "org-admin"}, {"snstadmin", "super-admin"}} {
		if st, b := do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": u.name, "password": "Passw0rd!2345", "role": u.role, "tenant_id": "acme-prod"}); st != 201 {
			t.Fatalf("create %s: %d %s", u.name, st, b)
		}
		tok := login(t, srv, u.name, "Passw0rd!2345").Token
		if st, b := putSNSKeys(t, srv, tok, nil); st != 403 {
			t.Errorf("%s PUT keys = %d, want 403: %s", u.role, st, b)
		}
		if st, _ := do(t, srv, "PUT", "/api/notify/sns", tok, map[string]any{"clear_credentials": true}); st != 403 {
			t.Errorf("%s clear keys = %d, want 403", u.role, st)
		}
		if st, _ := do(t, srv, "GET", "/api/notify/sns", tok, nil); st != 403 {
			t.Errorf("%s GET = %d, want 403", u.role, st)
		}
	}
	if c := s.notifyCfg.cfg.SNS; c.AccessKeyID != "" || c.SecretAccessKey != "" || c.Enabled {
		t.Fatal("a refused tenant-admin PUT must store nothing")
	}
	// The platform owner, same body, is accepted — the 403s above are the gate.
	if st, b := putSNSKeys(t, srv, admin, nil); st != 200 {
		t.Fatalf("platform owner PUT keys: %d %s", st, b)
	}
}

// With sealing dormant a NEW key is refused (503) and nothing is written: a
// dormant vault passes values through, so storing would mean plaintext on
// disk. Clearing stays possible.
func TestSNSKeysRefusedWhileSealingIsDormant(t *testing.T) {
	srv, s := newG10NotifyServer(t) // no vault = dormant
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	st, b := putSNSKeys(t, srv, admin, nil)
	if st != http.StatusServiceUnavailable || !strings.Contains(string(b), "sealing is off") {
		t.Fatalf("dormant sealing PUT keys = %d %s, want 503 naming sealing", st, b)
	}
	assertNoSNSSecret(t, "503 response", string(b))
	if c := s.notifyCfg.cfg.SNS; c.AccessKeyID != "" || c.SecretAccessKey != "" || c.Enabled {
		t.Fatalf("a refused PUT must store nothing: enabled=%v", c.Enabled)
	}
	raw, err := os.ReadFile(s.notifyCfg.path)
	if err != nil {
		t.Fatal(err)
	}
	assertNoSNSSecret(t, "notify.json", string(raw))

	// The form is told up front.
	_, view := do(t, srv, "GET", "/api/notify/sns", admin, nil)
	if !strings.Contains(string(view), `"sealing_available":false`) {
		t.Fatalf("GET must report sealing_available=false: %s", view)
	}
	// The destination alone still saves, and clearing is always allowed.
	if st, b := do(t, srv, "PUT", "/api/notify/sns", admin, map[string]any{
		"topic_arn": snsTestARN, "clear_credentials": true}); st != 200 {
		t.Fatalf("destination + clear while dormant = %d %s, want 200", st, b)
	}
}

// The one-shot env migration of the destination must not drop a key pair the
// operator already saved (with no destination yet).
func TestMigrateSNSFromEnvKeepsSavedKeys(t *testing.T) {
	t.Setenv("FEATURE_SNS_NOTIFICATIONS", "true")
	t.Setenv("SNS_TOPIC_ARN", snsTestARN)
	t.Setenv("SNS_PHONE_NUMBERS", "")
	t.Setenv("AWS_REGION", "")
	uak, usk, utok := snsUIKeys()
	st := &notifyConfigStore{cfg: notify.DefaultChannelConfig()}
	st.cfg.SNS.AccessKeyID, st.cfg.SNS.SecretAccessKey, st.cfg.SNS.SessionToken = uak, usk, utok
	if !st.migrateSNSFromEnv() {
		t.Fatal("the destination should migrate")
	}
	if c := st.cfg.SNS; c.TopicARN != snsTestARN || c.AccessKeyID != uak || c.SecretAccessKey != usk || c.SessionToken != utok {
		t.Fatal("migration must keep the saved key pair")
	}
}
