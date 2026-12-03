// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// outbound_network_route_test.go — Platform → Configuration → Outbound network
// (internal/egress) through the REAL router + auth middleware, and the proof
// that every converted outbound client actually rides the shared transport.
//
// §3a rule 3: the record is platform-GLOBAL plumbing (one proxy, one trust
// list for the whole installation), so the gate is requirePlatformAdmin. A
// tenant admin and an org admin each hold administration:admin inside their
// scope and MUST be refused on every route — read included: the page names
// the installation's proxy and trusted CAs.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/ai"
	"netops/backend/cloudconn"
	"netops/backend/internal/advisory/advsync"
	"netops/backend/internal/egress"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/ticketing"
	"netops/backend/nms"
	"netops/backend/notify"
	"netops/backend/safehttp"
)

func newOutboundFixture(t *testing.T) *featureFixture {
	t.Helper()
	f := newFeatureFixture(t)
	if f.s.egress == nil {
		f.s.egress = egress.NewManager(egress.Options{})
	}
	key := t.TempDir() + "/outbound_network.json"
	f.s.egressStore = egress.NewStore(egress.StoreDeps{Key: key, Load: platformdb.Load, Save: platformdb.Save, OnChange: f.s.egress.Apply})
	return f
}

func TestOutboundNetworkIsPlatformAdminOnly(t *testing.T) {
	f := newOutboundFixture(t)
	if st, b := f.call("POST", "/api/orgs", f.admin, map[string]any{"name": "Acme Corp"}); st != 201 {
		t.Fatalf("create org: %d %s", st, b)
	}
	if st, _ := f.call("POST", "/api/tenants", f.admin, map[string]any{"name": "Acme Prod", "org_id": "acme-corp"}); st != 201 {
		t.Fatal("create tenant")
	}
	for _, u := range []map[string]any{
		{"username": "orgboss", "password": "Passw0rd!2345", "role": "org-admin", "tenant_id": "acme-prod"},
		{"username": "tadmin", "password": "Passw0rd!2345", "role": "super-admin", "tenant_id": "acme-prod"},
	} {
		if st, _ := f.call("POST", "/api/users", f.admin, u); st != 201 {
			t.Fatal("create user")
		}
	}
	put := map[string]any{"mode": "manual", "proxy_url": "http://proxy.corp.example:3128", "proxy_username": "svc",
		"proxy_password": "placeholder-" + strings.Repeat("p", 16), "no_proxy": []string{".corp.example"}}
	routes := []struct {
		method, path string
		body         any
	}{
		{"GET", egress.Path, nil},
		{"PUT", egress.Path, put},
		{"POST", egress.CAPath, map[string]any{"pem": "x"}},
		{"DELETE", egress.CAPath, map[string]any{"fingerprint": strings.Repeat("AB", 32)}},
		{"POST", egress.TestPath, map[string]any{"destination_id": "cisa-kev"}},
		{"POST", egress.TrustPath, map[string]any{"destination_id": "cisa-kev", "fingerprint": strings.Repeat("AB", 32)}},
	}
	for _, rt := range routes {
		if st, _ := f.call(rt.method, rt.path, "", rt.body); st != 401 {
			t.Errorf("unauthenticated %s %s = %d, want 401", rt.method, rt.path, st)
		}
	}
	for _, who := range []string{"orgboss", "tadmin"} {
		tok := login(t, f.ts, who, "Passw0rd!2345").Token
		for _, rt := range routes {
			if st, _ := f.call(rt.method, rt.path, tok, rt.body); st != 403 {
				t.Errorf("%s %s %s = %d, want 403", who, rt.method, rt.path, st)
			}
			if st, _ := f.call(rt.method, rt.path+"?as_tenant=acme-prod", tok, rt.body); st != 403 {
				t.Errorf("%s as_tenant %s %s = %d, want 403", who, rt.method, rt.path, st)
			}
		}
	}
	if f.s.egressStore.Current().Mode != egress.ModeInstall {
		t.Fatal("a refused caller changed the outbound network settings")
	}
	st, b := f.call("PUT", egress.Path, f.admin, put)
	if st != 200 {
		t.Fatalf("platform admin PUT = %d %s", st, b)
	}
	st, b = f.call("GET", egress.Path, f.admin, nil)
	if st != 200 || strings.Contains(string(b), strings.Repeat("p", 16)) {
		t.Fatalf("platform admin GET = %d (the proxy password must never come back) %s", st, b)
	}
	var v egress.View
	if err := json.Unmarshal(b, &v); err != nil {
		t.Fatal(err)
	}
	if v.Mode != egress.ModeManual || !v.ProxyPasswordSet || v.InForce.ProxySource != "settings" {
		t.Fatalf("view: %+v", v)
	}
	if f.s.egress.Status().ProxySource != "settings" {
		t.Fatal("the saved record was not applied live to the shared layer")
	}
	// A free-form test outside the allowlist is refused (no SSRF probe).
	if st, _ := f.call("POST", egress.TestPath, f.admin, map[string]any{"url": "https://10.0.0.5/"}); st != 400 {
		t.Fatalf("a private test target = %d, want 400", st)
	}
	evs, err := f.s.audit.List("", true, auditQuery{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	found := 0
	for _, e := range evs {
		if e.Detail["action"] == "outbound_network_set" && e.Status == 200 {
			found++
			if strings.Contains(fmtJSON(e.Detail), strings.Repeat("p", 16)) {
				t.Fatal("the proxy password reached the audit trail")
			}
		}
	}
	if found != 1 {
		t.Fatalf("audit rows = %d, want 1", found)
	}
}

func fmtJSON(v any) string { b, _ := json.Marshal(v); return string(b) }

// recordingProxy refuses every CONNECT (502) after recording its target:
// enough to prove WHICH client went through the shared transport, with no
// network and no TLS needed.
type recordingProxy struct {
	srv  *httptest.Server
	mu   sync.Mutex
	seen []string
}

func newRecordingProxy(t *testing.T) *recordingProxy {
	t.Helper()
	p := &recordingProxy{}
	p.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.seen = append(p.seen, r.Host)
		p.mu.Unlock()
		http.Error(w, "recorded", http.StatusBadGateway)
	}))
	t.Cleanup(p.srv.Close)
	return p
}

func (p *recordingProxy) saw(host string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range p.seen {
		if s == host {
			return true
		}
	}
	return false
}

// TestEveryConvertedClientUsesTheSharedTransport is the injection test: with
// the shared layer set to a (recording) proxy, each converted outbound client
// must send its request THROUGH that proxy. A client that built its own
// transport would dial directly and the proxy would never see it.
func TestEveryConvertedClientUsesTheSharedTransport(t *testing.T) {
	proxy := newRecordingProxy(t)
	m := egress.NewManager(egress.Options{})
	m.Apply(egress.Config{Mode: egress.ModeManual, ProxyURL: proxy.srv.URL})
	installEgressSeams(m)
	t.Cleanup(func() {
		safehttp.SetEgress(nil)
		ai.SetProviderTransport(nil)
		cloudconn.SetEgressTransport(nil)
		notify.SetOutboundRoots(nil)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	get := func(c *http.Client, url string) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp, err := c.Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}
	nmsRT := nms.NewRuntime(nms.NewMemStore(), nms.Sinks{}, 0)
	nmsRT.SetEgressTransport(m.RoundTripper(egress.Open("nms-controllers")))
	bgp := newBGPFetcherWith(m)

	cases := []struct {
		name, host string
		run        func()
	}{
		{"safehttp (every notify/ITSM/TAC/chatops client)", "guarded.example.com:443", func() { get(safehttp.Client(5*time.Second), "https://guarded.example.com/") }},
		{"notify Slack", "hooks.slack.com:443", func() { _ = notify.NewSlack("https://hooks.slack.com/services/T/B/X").Send(testAlert()) }},
		{"notify PagerDuty", "events.pagerduty.com:443", func() { _ = notify.NewPagerDuty("routing-key-" + strings.Repeat("r", 20)).Send(testAlert()) }},
		{"notify ntfy", "ntfy.sh:443", func() { _ = notify.NewNtfy("https://ntfy.sh", "corr-test-topic", "").Send(testAlert()) }},
		{"notify Teams", "acme.webhook.office.com:443", func() { _ = notify.NewTeams("https://acme.webhook.office.com/webhookb2/x").Send(testAlert()) }},
		{"notify Twilio", "api.twilio.com:443", func() {
			_ = notify.NewTwilio("AC"+strings.Repeat("a1", 16), "placeholder-"+strings.Repeat("t", 16), "+14155550199", "+14155550100").Text("x")
		}},
		{"notify Jira", "acme.atlassian.net:443", func() {
			_ = notify.NewJira("https://acme.atlassian.net", "svc@example.com", "placeholder-"+strings.Repeat("j", 16), "OPS").Send(testAlert())
		}},
		{"ticketing Jira adapter", "corp.atlassian.net:443", func() {
			_ = ticketing.NewJiraAdapter().HealthCheck(ctx, ticketing.SystemConfig{System: "jira", InstanceURL: "https://corp.atlassian.net",
				User: "svc@example.com", APIToken: "placeholder-" + strings.Repeat("k", 16), ProjectKey: "OPS"})
		}},
		{"vendor advisory sync", "www.cisa.gov:443", func() { get(advsync.NewHTTPClient(5*time.Second), "https://www.cisa.gov/feed.json") }},
		{"Iris model provider", "api.openai.com:443", func() {
			_, _ = ai.ProviderDo(ctx, "https://api.openai.com/v1/chat/completions", nil, []byte(`{}`), "openai")
		}},
		{"cloud connector probe", "oauth2.googleapis.com:443", func() { get(cloudconn.NewGCPProbeClient().Client, "https://oauth2.googleapis.com/token") }},
		{"NMS controller (strict client)", "vmanage.sdwan.cisco.com:443", func() {
			get(nmsRT.HTTPClient(nms.Integration{}), "https://vmanage.sdwan.cisco.com/dataservice/device")
		}},
		{"BGP registry fetcher", "stat.ripe.net:443", func() { get(bgp.client, "https://stat.ripe.net/data/rpki-validation/data.json") }},
		{"BGP third-party web client", "geofeed.example.net:443", func() { get(bgp.webClient, "https://geofeed.example.net/geofeed.csv") }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tc.run()
			if !proxy.saw(tc.host) {
				proxy.mu.Lock()
				defer proxy.mu.Unlock()
				t.Fatalf("%s did not go through the shared outbound transport (proxy saw %v)", tc.name, proxy.seen)
			}
		})
	}
}
