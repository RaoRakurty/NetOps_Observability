// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// credentials_gate_test.go — GET /api/credentials reports the PLATFORM-GLOBAL
// integration posture (which provider credentials and feature flags the stack was
// started with). It used to discard the request entirely — no authorization was
// even possible — so every authenticated caller learned the platform's
// integration inventory. Per CLAUDE.md §3a rule 3 that is platform-owner surface:
// a tenant/org admin holds administration:admin, so a scope-blind requireAdmin
// would still be a privilege leak. These tests pin the gate.

import (
	"encoding/json"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestCredentialsRequiresPlatformAdmin(t *testing.T) {
	srv, s := newTestServerState(t)
	// The shared harness doesn't wire the notification config store; the handler
	// reads it at request time, so setting it on the live *server is enough.
	s.notifyCfg = newNotifyConfigStore(filepath.Join(t.TempDir(), "notify.json"), s)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	// A tenant with an ORG-ADMIN (full administration:admin) and an operator.
	st, b := do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Creds Tenant"})
	if st != 201 {
		t.Fatalf("create tenant: %d %s", st, b)
	}
	tenantID := idOf(t, b)
	for _, u := range []struct{ name, role string }{
		{"creds-tenant-admin", RoleOrgAdmin},
		{"creds-operator", RoleOperator},
	} {
		if st, b := do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": u.name, "password": "Passw0rd!2345", "role": u.role, "tenant_id": tenantID,
		}); st != 201 {
			t.Fatalf("create user %s: %d %s", u.name, st, b)
		}
		token := login(t, srv, u.name, "Passw0rd!2345").Token
		if st, b := do(t, srv, "GET", "/api/credentials", token, nil); st != 403 {
			t.Errorf("%s (%s) GET /api/credentials: status %d, want 403 (%s)", u.name, u.role, st, b)
		}
	}

	// An unauthenticated caller never reaches the handler at all.
	if st, _ := do(t, srv, "GET", "/api/credentials", "", nil); st != 401 {
		t.Errorf("anonymous GET /api/credentials: status %d, want 401", st)
	}

	// The platform owner still gets the full, unchanged response shape.
	st, b = do(t, srv, "GET", "/api/credentials", admin, nil)
	if st != 200 {
		t.Fatalf("platform owner GET /api/credentials: status %d, want 200 (%s)", st, b)
	}
	var got map[string]any
	if err := json.Unmarshal(b, &got); err != nil {
		t.Fatalf("decode credentials: %v (%s)", err, b)
	}
	for _, key := range []string{
		"netbox", "slack", "pagerduty", "smtp", "twilio", "aws_sns", "opensearch",
		"clickhouse", "copilot", "device_ssh", "active_verification",
	} {
		v, ok := got[key]
		if !ok {
			t.Errorf("response shape changed: missing key %q in %s", key, b)
			continue
		}
		if _, isBool := v.(bool); !isBool {
			t.Errorf("key %q must stay a presence boolean, got %T", key, v)
		}
	}
	// Presence flags only — never the secret itself.
	if len(got) != 11 {
		t.Errorf("unexpected credential keys (%d) — review for secret leakage: %s", len(got), b)
	}
}

// TestCredentialsReportsUIConfiguredIntegrations pins the presence booleans to
// the stores the admin UI writes. netbox/smtp/twilio/aws_sns used to read env
// only, so a channel configured in the product UI (owner rule 2026-12-07: a
// customer never puts a login in .env) reported false. Secrets are built at run
// time and must never appear in the response.
func TestCredentialsReportsUIConfiguredIntegrations(t *testing.T) {
	for _, k := range []string{
		"NETBOX_TOKEN", "NETBOX_URL", "NETBOX_INTERNAL_URL",
		"FEATURE_EMAIL_NOTIFICATIONS", "SMTP_HOST",
		"FEATURE_TWILIO_NOTIFICATIONS", "TWILIO_ACCOUNT_SID",
		"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_REGION",
		"FEATURE_SNS_NOTIFICATIONS", "SNS_TOPIC_ARN",
		"FEATURE_SLACK_NOTIFICATIONS", "FEATURE_PAGERDUTY_NOTIFICATIONS",
	} {
		t.Setenv(k, "")
	}
	srv, s := newTestServerState(t)
	dir := t.TempDir()
	s.notifyCfg = newNotifyConfigStore(filepath.Join(dir, "notify.json"), s)
	s.netboxCfg = newNetboxConfigStore(filepath.Join(dir, "netbox.json"), nil)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	presence := func() (map[string]bool, string) {
		t.Helper()
		st, b := do(t, srv, "GET", "/api/credentials", admin, nil)
		if st != 200 {
			t.Fatalf("GET /api/credentials: %d %s", st, b)
		}
		var got map[string]bool
		if err := json.Unmarshal(b, &got); err != nil {
			t.Fatalf("decode: %v (%s)", err, b)
		}
		return got, string(b)
	}
	keys := []string{"netbox", "smtp", "twilio", "aws_sns"}

	before, _ := presence()
	for _, k := range keys {
		if before[k] {
			t.Errorf("%s reported configured before anything was set", k)
		}
	}

	suffix := strconv.FormatInt(time.Now().UnixNano(), 36)
	smtpPass, twilioTok, netboxTok := "sp-"+suffix, "tt-"+suffix, "nb-"+suffix
	for _, put := range []struct {
		path string
		body map[string]any
	}{
		{"/api/notify/smtp", map[string]any{"enabled": true, "host": "smtp.example.com", "port": 587,
			"from": "a@example.com", "user": "u", "pass": smtpPass, "to": "noc@example.com"}},
		{"/api/notify/twilio", map[string]any{"enabled": true, "account_sid": "AC" + suffix,
			"auth_token": twilioTok, "from": "+15550000000", "to": "+15550000001"}},
		{"/api/notify/sns", map[string]any{"enabled": true,
			"topic_arn": "arn:aws:sns:us-east-1:123456789012:netops-alerts"}},
		{"/api/automation/netbox", map[string]any{"enabled": true,
			"url": "https://netbox.example.com", "token": netboxTok}},
	} {
		if st, b := do(t, srv, "PUT", put.path, admin, put.body); st != 200 {
			t.Fatalf("PUT %s: %d %s", put.path, st, b)
		}
	}

	// SNS keeps its AWS credential pair outside the store (out of scope here):
	// a stored destination alone is not a working channel.
	mid, _ := presence()
	if mid["aws_sns"] {
		t.Error("aws_sns reported configured with a topic but no AWS credential pair")
	}
	t.Setenv("AWS_ACCESS_KEY_ID", "ak-"+suffix)
	t.Setenv("AWS_SECRET_ACCESS_KEY", "sk-"+suffix)

	after, raw := presence()
	for _, k := range keys {
		if !after[k] {
			t.Errorf("%s configured in the UI but GET /api/credentials reports false (%s)", k, raw)
		}
	}
	for _, secret := range []string{smtpPass, twilioTok, netboxTok, "sk-" + suffix} {
		if strings.Contains(raw, secret) {
			t.Fatalf("GET /api/credentials leaked a secret: %s", raw)
		}
	}
}

// TestCredentialsPresenceNilStores: the presence helpers are nil-safe and fall
// back only to the env wiring the code still registers (feature switch ON).
func TestCredentialsPresenceNilStores(t *testing.T) {
	var n *notifyConfigStore
	var nb *netboxConfigStore
	t.Setenv("SMTP_HOST", "smtp.example.com")
	t.Setenv("TWILIO_ACCOUNT_SID", "AC1")
	t.Setenv("FEATURE_EMAIL_NOTIFICATIONS", "")
	t.Setenv("FEATURE_TWILIO_NOTIFICATIONS", "")
	if n.smtpConfigured() || n.twilioConfigured() || n.snsConfigured() || nb.tokenSet() {
		t.Fatal("nil stores with the feature switches off must report nothing configured")
	}
	t.Setenv("FEATURE_EMAIL_NOTIFICATIONS", "true")
	t.Setenv("FEATURE_TWILIO_NOTIFICATIONS", "true")
	if !n.smtpConfigured() || !n.twilioConfigured() {
		t.Fatal("legacy env-registered SMTP/Twilio channels must still report configured")
	}
}
