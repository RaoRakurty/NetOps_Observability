// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Route templates covered (the coverage guard matches this literal text):
//   "/api/notify/alert-contacts"  "/api/notify/alert-contacts/"

package backend

// alert_contacts_isolation_test.go — CLAUDE.md §3a rule 5 for a tenant's own
// EMAIL / SMS notification contacts (A5, internal/alertcontacts) and their
// use by the security notifier, on the org_isolation_test.go template: two
// orgs, one org-admin each, through the REAL router, auth middleware and
// s.alertContactsAuthz.
//
// Asserted:
//   - API: own-only list; ?as_tenant into the other org ignored; a tenant in
//     the body ignored (the owner is the token's); another tenant's id → 404 on
//     GET, PUT, DELETE and test, and nothing changes; an operator (no
//     administration) is refused; the platform owner reads both and cannot
//     write without choosing a workspace;
//   - DELIVERY: tenant A's CRITICAL advisory reaches A's email AND SMS
//     contacts and never B's (a version match alone is critical); a WARNING
//     reaches B's email but not SMS; the
//     digest reaches email only; no outbound text carries a username; the
//     platform realm reaches no contact.

import (
	"context"
	"encoding/json"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/alertcontacts"
	"netops/backend/internal/secnotify"
	"netops/backend/models"
	"netops/backend/notify"
)

type acHit struct {
	tenant, system, to, text, severity string
}

type acProbe struct {
	mu   sync.Mutex
	hits []acHit
}

type acSender struct {
	p                  *acProbe
	tenant, system, to string
}

func (s *acSender) Name() string { return "probe-" + s.system }
func (s *acSender) Send(a models.Alert) error {
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	s.p.hits = append(s.p.hits, acHit{tenant: s.tenant, system: s.system, to: s.to,
		text: a.Labels["title"] + "\n" + a.Summary + "\n" + a.Description, severity: a.Severity})
	return nil
}

func (p *acProbe) build(tenant string, l notify.TenantLane) notify.Channel {
	if len(l.Targets) != 1 {
		return nil
	}
	return &acSender{p: p, tenant: tenant, system: l.System, to: l.Targets[0]}
}

func (p *acProbe) take() []acHit {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.hits
	p.hits = nil
	return out
}

func (p *acProbe) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.hits)
}

// twoOrgAdmins is twoOrgs with an ORG-ADMIN per org (the contacts are
// administration data) plus an operator in org A.
func twoOrgAdmins(t *testing.T, call func(method, path, token string, body any) (int, []byte), loginAs func(string) string) (a, b *orgFixture, operatorA string) {
	t.Helper()
	admin := loginAs("admin")
	fix := map[string]*orgFixture{}
	for _, name := range []string{"A", "B"} {
		st, body := call("POST", "/api/orgs", admin, map[string]any{"name": "AC Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, body)
		}
		orgID := idOf(t, body)
		st, body = call("POST", "/api/tenants", admin, map[string]any{"name": "AC Tenant " + name, "org_id": orgID})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, body)
		}
		tenantID := idOf(t, body)
		user := "ac-admin-" + strings.ToLower(name)
		if st, body := call("POST", "/api/users", admin, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": RoleOrgAdmin, "tenant_id": tenantID,
		}); st != 201 {
			t.Fatalf("create admin %s: %d %s", name, st, body)
		}
		fix[name] = &orgFixture{orgID: orgID, tenantID: tenantID, user: user, token: loginAs(user)}
	}
	if st, body := call("POST", "/api/users", admin, map[string]any{
		"username": "ac-operator-a", "password": "Passw0rd!2345", "role": RoleOperator, "tenant_id": fix["A"].tenantID,
	}); st != 201 {
		t.Fatalf("create operator: %d %s", st, body)
	}
	return fix["A"], fix["B"], loginAs("ac-operator-a")
}

func TestAlertContactsCrossOrgIsolation(t *testing.T) {
	srv, s := newTestServerState(t)
	call := func(method, path, token string, body any) (int, []byte) { return do(t, srv, method, path, token, body) }
	loginAs := func(user string) string { return login(t, srv, user, "Passw0rd!2345").Token }
	a, b, operatorA := twoOrgAdmins(t, call, loginAs)
	admin := loginAs("admin")

	// Fresh, isolated contacts store and API on the live server.
	kvData := map[string][]byte{}
	var kvMu sync.Mutex
	store, err := alertcontacts.NewKVStore(alertcontacts.KV{Key: "alert_contacts.json",
		Load: func(k string) ([]byte, error) {
			kvMu.Lock()
			defer kvMu.Unlock()
			if v, ok := kvData[k]; ok {
				return v, nil
			}
			return nil, fs.ErrNotExist
		},
		Save: func(k string, v []byte) error {
			kvMu.Lock()
			defer kvMu.Unlock()
			kvData[k] = append([]byte(nil), v...)
			return nil
		}})
	if err != nil {
		t.Fatal(err)
	}
	probe := &acProbe{}
	// Providers "configured" (the probe stands in for the real senders, so
	// nothing leaves the process; the values are never dialled).
	s.tenantContacts = notify.NewTenantContactSenders(notify.TenantContactProviders{
		SMTP: func() (notify.SMTPConfig, bool) {
			return notify.SMTPConfig{Enabled: true, Host: "relay.invalid", Port: 25, From: "correlix@platform.invalid"}, true
		},
		Twilio: func() (notify.TwilioConfig, bool) {
			return notify.TwilioConfig{Enabled: true, AccountSID: "AC" + "probe", AuthToken: "t" + "k", From: "+15005550006"}, true
		},
	})
	api, err := alertcontacts.NewAPI(alertcontacts.APIDeps{
		Store: store, Authz: s.alertContactsAuthz, WriteJSON: writeJSON, WriteError: writeError,
		Providers: func() alertcontacts.Providers { return alertcontacts.Providers{Email: true, SMS: "twilio"} },
		Test: func(_ context.Context, tenant string, c alertcontacts.Contact) error {
			kind := notify.TenantLaneEmail
			if c.Kind == alertcontacts.KindSMS {
				kind = notify.TenantLaneSMS
			}
			return probe.build(tenant, notify.TenantLane{System: kind, Targets: []string{c.Address}}).Send(models.Alert{Severity: "test", Labels: map[string]string{"title": "test"}})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	s.alertContacts, s.alertContactsAPI = store, api

	// ── API ──────────────────────────────────────────────────────────────────
	create := func(token string, body map[string]any) map[string]any {
		t.Helper()
		st, out := call("POST", "/api/notify/alert-contacts", token, body)
		if st != 201 {
			t.Fatalf("create %v: %d %s", body, st, out)
		}
		var c map[string]any
		if err := json.Unmarshal(out, &c); err != nil {
			t.Fatal(err)
		}
		return c
	}
	aMail := create(a.token, map[string]any{"kind": "email", "address": "noc@a.example", "tenant_id": b.tenantID})
	if aMail["tenant_id"] != a.tenantID {
		t.Fatalf("CROSS-TENANT WRITE: a body tenant chose the owner: %v", aMail)
	}
	create(a.token, map[string]any{"kind": "sms", "address": "+14155550101"})
	bMail := create(b.token, map[string]any{"kind": "email", "address": "noc@b.example"})
	create(b.token, map[string]any{"kind": "sms", "address": "+14155550202"})
	bID := bMail["id"].(string)

	list := func(token, query string) []alertcontacts.Contact {
		t.Helper()
		st, out := call("GET", "/api/notify/alert-contacts"+query, token, nil)
		if st != 200 {
			t.Fatalf("list: %d %s", st, out)
		}
		var v alertcontacts.ListView
		if err := json.Unmarshal(out, &v); err != nil {
			t.Fatal(err)
		}
		return v.Contacts
	}
	for _, c := range list(a.token, "?as_tenant="+b.tenantID+"&tenant="+b.tenantID) {
		if c.TenantID != a.tenantID {
			t.Fatalf("CROSS-TENANT LEAK: A listed %+v", c)
		}
	}
	if n := len(list(a.token, "")); n != 2 {
		t.Fatalf("A lists %d contacts, want 2", n)
	}
	for _, tc := range []struct {
		method, path string
		body         any
	}{
		{"GET", "/api/notify/alert-contacts/" + bID, nil},
		{"PUT", "/api/notify/alert-contacts/" + bID, map[string]any{"address": "attacker@evil.example", "enabled": false}},
		{"DELETE", "/api/notify/alert-contacts/" + bID, nil},
		{"POST", "/api/notify/alert-contacts/" + bID + "/test", nil},
	} {
		if st, out := call(tc.method, tc.path, a.token, tc.body); st != 404 || strings.Contains(string(out), "noc@b.example") {
			t.Fatalf("%s %s by A = %d %s, want 404", tc.method, tc.path, st, out)
		}
	}
	if probe.count() != 0 {
		t.Fatalf("a cross-tenant test reached a recipient: %+v", probe.take())
	}
	for _, c := range list(b.token, "") {
		if c.ID == bID && (c.Address != "noc@b.example" || !c.Enabled) {
			t.Fatalf("B's contact was changed by A: %+v", c)
		}
	}
	if st, _ := call("GET", "/api/notify/alert-contacts", operatorA, nil); st != 403 {
		t.Fatalf("an operator read the contacts: %d", st)
	}
	if st, _ := call("POST", "/api/notify/alert-contacts", operatorA, map[string]any{"kind": "email", "address": "x@a.example"}); st != 403 {
		t.Fatalf("an operator wrote a contact: %d", st)
	}
	if n := len(list(admin, "")); n != 4 {
		t.Fatalf("the platform owner's all-workspaces view = %d, want 4", n)
	}
	if st, _ := call("POST", "/api/notify/alert-contacts", admin, map[string]any{"kind": "email", "address": "x@y.example"}); st != 400 {
		t.Fatalf("an all-workspaces write = %d, want 400", st)
	}

	// ── DELIVERY ─────────────────────────────────────────────────────────────
	d := notify.NewDispatcher()
	t.Cleanup(d.Close)
	s.notifier = d
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	n, err := secnotify.New(secnotify.Deps{
		Store: secnotify.NewMemStore(), Delivery: newSecNotifyDelivery(s, nil, probe.build),
		Tenants: func() []string { return []string{a.tenantID, b.tenantID} },
		Redact:  ai.RedactUsernames, Now: func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	sweep := func(d0 time.Duration) {
		now = now.Add(d0)
		n.Tick(ctx)
	}
	sweep(0)
	waitFor := func(k int) []acHit {
		t.Helper()
		settle(t, d, func() bool { return probe.count() >= k })
		return probe.take()
	}
	row := func(tenant, device, state string, critical bool) *secnotify.AdvisoryRow {
		return &secnotify.AdvisoryRow{Tenant: tenant, DeviceID: device, Source: "cisco", AdvisoryID: "cisco-sa-test",
			Title: "Web UI privilege escalation (configured from console by fixture-person on vty0)", URL: "https://sec.example/cisco-sa-test",
			State: state, Critical: critical, CVSS: 10, KEV: true}
	}
	change := func(r *secnotify.AdvisoryRow) {
		t.Helper()
		if err := n.AdvisoryChanged(ctx, secnotify.AdvisoryChange{After: r, At: now}); err != nil {
			t.Fatal(err)
		}
	}
	change(row(a.tenantID, "edge-a", "affected_exposed", true))
	change(row("global", "core", "affected_exposed", true))
	sweep(2 * time.Minute)
	hits := waitFor(2)
	sys := map[string]string{}
	for _, h := range hits {
		if h.tenant != a.tenantID || strings.Contains(h.to, "b.example") || h.to == "+14155550202" {
			t.Fatalf("CROSS-TENANT DELIVERY: A's critical reached %+v", h)
		}
		if strings.Contains(h.text, "fixture-person") {
			t.Fatalf("a username reached a contact: %q", h.text)
		}
		sys[h.system] = h.to
	}
	if sys[notify.TenantLaneEmail] != "noc@a.example" || sys[notify.TenantLaneSMS] != "+14155550101" || len(hits) != 2 {
		t.Fatalf("critical must reach A's email AND SMS contacts: %+v", hits)
	}

	// A critical advisory matching B's device VERSION (feature not checked) is
	// critical too (owner 2026-12-03): B's email and SMS, never A's.
	change(row(b.tenantID, "edge-b", "affected_exposure_not_checked", true))
	sweep(2 * time.Minute)
	hits = waitFor(2)
	for _, h := range hits {
		if h.tenant != b.tenantID || strings.Contains(h.to, "a.example") || h.to == "+14155550101" || h.severity != secnotify.SevCritical {
			t.Fatalf("B's critical: %+v", hits)
		}
	}
	// A warning for B (a certificate expiring within 7 days): email, never SMS.
	if err := n.Observe(ctx, secnotify.Observation{Tenant: b.tenantID, Type: "cert_expiring_7d", Subject: "edge-b|cert", DeviceID: "edge-b"}); err != nil {
		t.Fatal(err)
	}
	sweep(2 * time.Minute)
	hits = waitFor(1)
	time.Sleep(200 * time.Millisecond)
	hits = append(hits, probe.take()...)
	if len(hits) != 1 || hits[0].system != notify.TenantLaneEmail || hits[0].to != "noc@b.example" || hits[0].severity != secnotify.SevWarning {
		t.Fatalf("a warning reaches email only: %+v", hits)
	}

	// The digest (a new non-critical advisory for A) reaches email only.
	change(row(a.tenantID, "edge-a2", "affected_exposure_not_checked", false))
	sweep(24 * time.Hour)
	hits = waitFor(1)
	time.Sleep(200 * time.Millisecond)
	hits = append(hits, probe.take()...)
	if len(hits) != 1 || hits[0].system != notify.TenantLaneEmail || hits[0].to != "noc@a.example" || !strings.Contains(hits[0].text, "Daily security digest") {
		t.Fatalf("the digest reaches email only: %+v", hits)
	}

	// The policy view names A's configured lanes (classes only).
	if got := s.securityConfiguredLanes(a.tenantID); strings.Join(got, ",") != "email,sms" {
		t.Fatalf("A's configured lanes = %v", got)
	}
}
