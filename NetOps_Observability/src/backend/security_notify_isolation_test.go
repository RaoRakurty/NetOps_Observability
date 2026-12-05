// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Route templates covered (the coverage guard matches this literal text):
//   "/api/security/notifications/episodes"  "/api/security/notifications/episodes/"
//   "/api/security/notifications/policy"

package backend

// security_notify_isolation_test.go — CLAUDE.md §3a rule 5 for the SECURITY
// NOTIFIER (N1, internal/secnotify), on the org_isolation_test.go template:
// two orgs, one tenant and one operator each, through the REAL router, auth
// middleware and s.secNotifyAuthz. Delivery runs through a real
// notify.Dispatcher pool and the production lane resolver; only the final
// sender is a probe, so nothing leaves the process.
//
// Asserted:
//   - ROUTING: tenant A's observation reaches A's lanes and never B's (nor the
//     platform's own); critical pages (PagerDuty), warning goes to chat only;
//     a platform-realm observation reaches no lane at all;
//   - USERNAMES: the account a producer leaked into its text never reaches a
//     lane (the real ai.RedactUsernames), and the device-user note does;
//   - API: own-only list; another tenant's id → 404 on GET and ack;
//     ?as_tenant into the other org ignored; a tenant in the ack body is never
//     read (the ack lands on the episode's own tenant, stamped by the caller);
//     the policy view is served to both and carries no tenant data.

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/secnotify"
	"netops/backend/models"
	"netops/backend/notify"
)

// snProbe is the fake final sender: (lane secret, alert text).
type snProbe struct {
	mu   sync.Mutex
	hits []snHit
}

type snHit struct {
	secret, id, text string
	resolve          bool
}

type snSender struct {
	p *snProbe
	l notify.TenantLane
}

func (s *snSender) Name() string { return "probe-" + s.l.System }
func (s *snSender) rec(a models.Alert, resolve bool) error {
	s.p.mu.Lock()
	defer s.p.mu.Unlock()
	s.p.hits = append(s.p.hits, snHit{secret: s.l.Secret, id: a.ID, text: a.Rule + "\n" + a.Summary + "\n" + a.Description, resolve: resolve})
	return nil
}
func (s *snSender) Send(a models.Alert) error { return s.rec(a, false) }

type snPD struct{ snSender }

func (s *snPD) SendResolve(a models.Alert) error { return s.rec(a, true) }

func (p *snProbe) build(l notify.TenantLane) notify.Channel {
	if l.System == notify.TenantLanePagerDuty {
		return &snPD{snSender{p: p, l: l}}
	}
	return &snSender{p: p, l: l}
}

func (p *snProbe) take() []snHit {
	p.mu.Lock()
	defer p.mu.Unlock()
	out := p.hits
	p.hits = nil
	return out
}

func (p *snProbe) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.hits)
}

func TestSecurityNotifierCrossOrgIsolation(t *testing.T) {
	srv, s := newTestServerState(t)
	call := func(method, path, token string, body any) (int, []byte) { return do(t, srv, method, path, token, body) }
	loginAs := func(user string) string { return login(t, srv, user, "Passw0rd!2345").Token }
	a, b := twoOrgs(t, call, loginAs, "SN")
	admin := loginAs("admin")

	// ── lanes: each tenant's own config; the platform has lanes too ──────────
	const (
		hookA = "https://hooks.example.test/services/SA/secretA"
		keyA  = "rk-sn-secret-a"
		hookB = "https://hooks.example.test/services/SB/secretB"
		keyB  = "rk-sn-secret-b"
		hookP = "https://hooks.example.test/services/SP/secretPlatform"
	)
	s.itsmCfg = newITSMConfigStore(nil, t.TempDir()+"/itsm.json")
	s.itsmCfg.SetConfigForTest(a.tenantID, itsmConfig{
		Slack: slackRCAConfig{Enabled: true, WebhookURL: hookA}, PagerDuty: pagerDutyRCAConfig{Enabled: true, RoutingKey: keyA}})
	s.itsmCfg.SetConfigForTest(b.tenantID, itsmConfig{
		Slack: slackRCAConfig{Enabled: true, WebhookURL: hookB}, PagerDuty: pagerDutyRCAConfig{Enabled: true, RoutingKey: keyB}})
	s.itsmCfg.SetConfigForTest("", itsmConfig{Slack: slackRCAConfig{Enabled: true, WebhookURL: hookP}})

	d := notify.NewDispatcher()
	t.Cleanup(d.Close)
	s.notifier = d
	probe := &snProbe{}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	clock := func() time.Time { return now }
	n, err := secnotify.New(secnotify.Deps{
		Store: secnotify.NewMemStore(), Delivery: newSecNotifyDelivery(s, probe.build, nil),
		Tenants: func() []string { return []string{a.tenantID, b.tenantID} },
		Covered: s.maintenanceCoveredAt, Redact: ai.RedactUsernames, Now: clock,
	})
	if err != nil {
		t.Fatal(err)
	}
	api, err := secnotify.NewAPI(secnotify.APIDeps{Notifier: n, Authz: s.secNotifyAuthz, WriteJSON: writeJSON, WriteError: writeError})
	if err != nil {
		t.Fatal(err)
	}
	s.secNotify, s.secNotifyAPI = n, api

	ctx := context.Background()
	observe := func(o secnotify.Observation) {
		t.Helper()
		if err := n.Observe(ctx, o); err != nil {
			t.Fatal(err)
		}
	}
	sweep := func() {
		now = now.Add(2 * time.Minute)
		n.Tick(ctx)
	}
	waitFor := func(k int) []snHit {
		t.Helper()
		settle(t, d, func() bool { return probe.count() >= k })
		return probe.take()
	}

	// ── ROUTING ──────────────────────────────────────────────────────────────
	observe(secnotify.Observation{Tenant: a.tenantID, Type: "telnet_enabled", Subject: "edge-a|telnet", DeviceID: "edge-a",
		Summary: "Configured from console by fixture-person on vty0: telnet enabled", ByDeviceUser: true})
	observe(secnotify.Observation{Tenant: b.tenantID, Type: "cert_expiring_7d", Subject: "edge-b|cert", DeviceID: "edge-b"})
	observe(secnotify.Observation{Tenant: "global", Type: "telnet_enabled", Subject: "core|telnet", DeviceID: "core"})
	sweep()
	hits := waitFor(3)
	got := map[string]int{}
	for _, h := range hits {
		got[h.secret]++
		if strings.Contains(h.text, "fixture-person") {
			t.Fatalf("a username reached a lane: %q", h.text)
		}
	}
	if got[hookA] != 1 || got[keyA] != 1 || got[hookB] != 1 || got[keyB] != 0 || got[hookP] != 0 || len(got) != 3 {
		t.Fatalf("delivery = %v; want A's critical on A's Slack + PagerDuty, B's warning on B's Slack only, nothing on the platform's lanes", got)
	}
	for _, h := range hits {
		if h.secret == hookA && !strings.Contains(h.text, "by a device user") {
			t.Fatalf("A's message does not say a device user did it: %q", h.text)
		}
	}

	// ── API ──────────────────────────────────────────────────────────────────
	episodes := func(token, query string) []secnotify.Episode {
		t.Helper()
		st, body := call("GET", "/api/security/notifications/episodes"+query, token, nil)
		if st != 200 {
			t.Fatalf("list%s: %d %s", query, st, body)
		}
		var out struct {
			Episodes []secnotify.Episode `json:"episodes"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatal(err)
		}
		return out.Episodes
	}
	listA := episodes(a.token, "")
	if len(listA) != 1 || listA[0].TenantID != a.tenantID {
		t.Fatalf("A's list = %+v", listA)
	}
	listB := episodes(b.token, "")
	if len(listB) != 1 || listB[0].TenantID != b.tenantID {
		t.Fatalf("B's list = %+v", listB)
	}
	if l := episodes(a.token, "?as_tenant="+b.tenantID); len(l) != 1 || l[0].ID != listA[0].ID {
		t.Fatalf("CROSS-TENANT LEAK: as_tenant walked A into B: %+v", l)
	}
	idA, idB := listA[0].ID, listB[0].ID
	if st, body := call("GET", "/api/security/notifications/episodes/"+idB, a.token, nil); st != 404 || strings.Contains(string(body), "edge-b") {
		t.Fatalf("A read B's episode: %d %s", st, body)
	}
	if st, _ := call("GET", "/api/security/notifications/episodes/sn-00000000000000000000000000000000", a.token, nil); st != 404 {
		t.Fatalf("an absent id: %d", st)
	}
	if st, body := call("POST", "/api/security/notifications/episodes/"+idB+"/ack", a.token, map[string]any{"tenant_id": b.tenantID}); st != 404 {
		t.Fatalf("A acknowledged B's episode: %d %s", st, body)
	}
	st, body := call("POST", "/api/security/notifications/episodes/"+idA+"/ack", a.token, map[string]any{"tenant_id": b.tenantID, "acked_by": "someone-else"})
	if st != 200 {
		t.Fatalf("A acks its own: %d %s", st, body)
	}
	var acked secnotify.Episode
	if err := json.Unmarshal(body, &acked); err != nil {
		t.Fatal(err)
	}
	if acked.TenantID != a.tenantID || acked.AckedBy == "" || acked.AckedBy == "someone-else" {
		t.Fatalf("ack = %+v; the body must not choose the tenant or the actor", acked)
	}
	if l := episodes(b.token, ""); l[0].AckedBy != "" {
		t.Fatalf("A's ack touched B's episode: %+v", l[0])
	}
	// The platform owner (cross) sees both tenants' episodes.
	if l := episodes(admin, ""); len(l) != 2 {
		t.Fatalf("the platform owner's view = %+v", l)
	}

	// ── POLICY ───────────────────────────────────────────────────────────────
	for _, token := range []string{a.token, b.token} {
		st, body := call("GET", "/api/security/notifications/policy", token, nil)
		if st != 200 || strings.Contains(string(body), a.tenantID) || strings.Contains(string(body), b.tenantID) {
			t.Fatalf("policy: %d %s", st, body)
		}
		var pv secnotify.PolicyView
		if err := json.Unmarshal(body, &pv); err != nil || len(pv.Types) == 0 || len(pv.Matrix["critical"]["immediate"]) == 0 {
			t.Fatalf("policy view = %+v (%v)", pv, err)
		}
	}
}
