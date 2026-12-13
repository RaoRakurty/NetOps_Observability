// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// audit_coverage_test.go — the audit log covers what a signed-in person does
// (owner 2026-12-13): documents handed out, embedded tools opened, sign-out by
// name, refused sign-ins, and names a reader can recognise.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/audit"
	"netops/backend/internal/ratelimit"
	"netops/backend/internal/rca"
	"netops/backend/internal/token"
)

func auditedGet(t *testing.T, h http.HandlerFunc, method string) []AuditEvent {
	t.Helper()
	repo := &recordingAuditRepo{}
	s := &server{audit: repo}
	w := httptest.NewRecorder()
	s.withAudit(h).ServeHTTP(w, req(method, "/api/some/document", "", acme()))
	return repo.recorded
}

func TestAuditRecordsEveryDocumentHandedOut(t *testing.T) {
	attach := func(w http.ResponseWriter) {
		w.Header().Set("Content-Disposition", `attachment; filename="devices.csv"`)
	}
	cases := []struct {
		name   string
		method string
		h      http.HandlerFunc
		want   string // method of the one record, "" = none
	}{
		// The point of the design: a handler that says nothing is still covered.
		{"attachment nobody instrumented", "GET", func(w http.ResponseWriter, _ *http.Request) {
			attach(w)
			_, _ = w.Write([]byte("a,b"))
		}, audit.MethodDownload},
		{"inline document", "GET", func(w http.ResponseWriter, r *http.Request) {
			audit.SetNote(r.Context(), audit.Note{Document: true, Detail: map[string]any{"action": "x"}})
			_, _ = w.Write([]byte("<html>"))
		}, audit.MethodDownload},
		{"download with its own record", "GET", func(w http.ResponseWriter, r *http.Request) {
			audit.MarkRecorded(r.Context())
			attach(w)
			_, _ = w.Write([]byte("x"))
		}, ""},
		{"page data", "GET", func(w http.ResponseWriter, _ *http.Request) { writeJSON(w, 200, map[string]any{}) }, ""},
		{"document that could not be built", "GET", func(w http.ResponseWriter, _ *http.Request) {
			attach(w)
			w.WriteHeader(http.StatusInternalServerError)
		}, ""},
		// MarkRecorded must never hide a change or a refusal.
		{"change marked recorded", "POST", func(w http.ResponseWriter, r *http.Request) {
			audit.MarkRecorded(r.Context())
			w.WriteHeader(http.StatusOK)
		}, "POST"},
		{"refusal marked recorded", "GET", func(w http.ResponseWriter, r *http.Request) {
			audit.MarkRecorded(r.Context())
			w.WriteHeader(http.StatusForbidden)
		}, "GET"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := auditedGet(t, c.h, c.method)
			if c.want == "" {
				if len(got) != 0 {
					t.Fatalf("want no record, got %+v", got)
				}
				return
			}
			if len(got) != 1 || got[0].Method != c.want || got[0].Actor != acme().Sub || got[0].Tenant != "acme" {
				t.Fatalf("want one %s record by %s, got %+v", c.want, acme().Sub, got)
			}
		})
	}
	got := auditedGet(t, cases[0].h, "GET")
	if got[0].Detail["file"] != "devices.csv" {
		t.Errorf("the record must name the file: %+v", got[0].Detail)
	}
	if auditSignalWorthy(got[0]) {
		t.Error("a download is a read: it must not reach the change feed as a change")
	}
}

// A handler cannot move an authenticated caller's record to another tenant.
func TestAuditNoteTenantIsIgnoredForASignedInCaller(t *testing.T) {
	got := auditedGet(t, func(w http.ResponseWriter, r *http.Request) {
		audit.SetNote(r.Context(), audit.Note{Tenant: "globex", Document: true})
	}, "GET")
	if len(got) != 1 || got[0].Tenant != "acme" {
		t.Fatalf("the tenant must come from the token: %+v", got)
	}
}

func TestRcaReportDownloadIsAudited(t *testing.T) {
	promoFakeCH(t, "acme")
	s := corrTestServer(t)
	s.rcaPromotions = newRcaPromotionStore("")
	s.rcaRevisions = newRcaRevisionStore("")
	if err := s.rcaPromotions.Set("acme", promoCorrID, rca.PromotionRecord{PromotedBy: "ops@acme", PromotedAt: "2026-07-18 12:00:00 UTC"}); err != nil {
		t.Fatal(err)
	}
	repo := &recordingAuditRepo{}
	s.audit = repo
	get := func(q string) {
		h := s.withAudit(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.serveRcaReport(w, r, promoCorrID) }))
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req(http.MethodGet, "/api/correlations/"+promoCorrID+"/rca-report"+q, "", acme()))
		if w.Code != http.StatusOK {
			t.Fatalf("%s: %d %s", q, w.Code, w.Body.String())
		}
	}
	get("") // the page's data
	if len(repo.recorded) != 0 {
		t.Fatalf("reading the case page is not a download: %+v", repo.recorded)
	}
	get("?format=html")
	if len(repo.recorded) != 1 || repo.recorded[0].Detail["action"] != "rca_report.download" ||
		repo.recorded[0].Detail["correlation_id"] != promoCorrID || repo.recorded[0].Actor != "a@acme" {
		t.Fatalf("the report download is not on the trail: %+v", repo.recorded)
	}
}

// auditRows reads /api/audit as `tok`.
func auditRows(t *testing.T, srv *httptest.Server, tok string) []map[string]any {
	t.Helper()
	st, b := do(t, srv, "GET", "/api/audit?limit=1000", tok, nil)
	if st != 200 {
		t.Fatalf("audit: %d %s", st, b)
	}
	var out []map[string]any
	if err := json.Unmarshal(b, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func findRow(rows []map[string]any, match func(row, detail map[string]any) bool) map[string]any {
	for _, r := range rows {
		d, _ := r["detail"].(map[string]any)
		if d == nil {
			d = map[string]any{}
		}
		if match(r, d) {
			return r
		}
	}
	return nil
}

func TestAuditNamesSignInsAndSignOuts(t *testing.T) {
	srv := newTestServer(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	const typedSecret = "Hunter2-typed-in-the-wrong-box"
	aliceID := createUserID(t, srv, admin, map[string]any{
		"username": "alice", "password": "Passw0rd!2345", "role": "super-admin", "tenant_id": "acme"})
	createUserID(t, srv, admin, map[string]any{
		"username": "gus", "password": "Passw0rd!2345", "role": "super-admin", "tenant_id": "globex"})

	wrong, wrongBody := do(t, srv, "POST", "/api/auth/login", "", map[string]any{"username": "alice", "password": "nope"})
	unknown, unknownBody := do(t, srv, "POST", "/api/auth/login", "", map[string]any{"username": typedSecret, "password": "x"})
	if wrong != 401 || unknown != 401 || string(wrongBody) != string(unknownBody) {
		t.Fatalf("the caller must not learn which it was: %d %s / %d %s", wrong, wrongBody, unknown, unknownBody)
	}
	alice := login(t, srv, "alice", "Passw0rd!2345")
	if st, b := do(t, srv, "POST", "/api/auth/logout", "", map[string]any{"refresh_token": alice.RefreshToken}); st != 200 {
		t.Fatalf("logout: %d %s", st, b)
	}
	aliceTok := login(t, srv, "alice", "Passw0rd!2345").Token

	// Alice's own administrator view: the refused attempt, named, in her tenant.
	rows := auditRows(t, srv, aliceTok)
	row := findRow(rows, func(_, d map[string]any) bool { return d["reason"] == "wrong_password" })
	if row == nil || row["account"] != aliceID || row["account_name"] != "alice" || row["actor"] != "" ||
		row["tenant"] != "acme" || row["decision"] != "deny" {
		t.Errorf("a wrong password must name the account it was for, and no actor: %+v", row)
	}
	row = findRow(rows, func(_, d map[string]any) bool { return d["reason"] == "logout" })
	if row == nil || row["actor"] != aliceID || row["actor_name"] != "alice" || row["decision"] != "allow" {
		t.Errorf("a sign-out must name the person and is not a refusal: %+v", row)
	}

	all := auditRows(t, srv, admin)
	row = findRow(all, func(_, d map[string]any) bool { return d["reason"] == "unknown_account" })
	if row == nil || row["account"] != nil {
		t.Errorf("an unknown name must be recorded as unknown: %+v", row)
	}
	if b, _ := json.Marshal(all); strings.Contains(string(b), typedSecret) {
		t.Error("text typed into the name box reached the audit log")
	}

	// §3a: another tenant's administrator sees none of it.
	gus := login(t, srv, "gus", "Passw0rd!2345").Token
	if b, _ := json.Marshal(auditRows(t, srv, gus)); strings.Contains(string(b), aliceID) || strings.Contains(string(b), `"alice"`) {
		t.Errorf("CROSS-TENANT LEAK: globex sees acme's account in the audit log")
	}
}

// A row a tenant may read must not name an account of another tenant.
func TestAuditNamesStayInsideTheEventTenant(t *testing.T) {
	srv, s := newTestServerState(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	gusID := createUserID(t, srv, admin, map[string]any{
		"username": "gus", "password": "Passw0rd!2345", "role": "super-admin", "tenant_id": "globex"})
	events := []AuditEvent{{Actor: gusID, Tenant: "acme"}}
	if got := s.auditNamed(acme(), events)[0]; got.ActorName != "" {
		t.Errorf("CROSS-TENANT LEAK: acme was told the name %q", got.ActorName)
	}
	owner := jwtClaims{Sub: "admin", Role: RoleSuperAdmin, Tenant: TenantGlobal}
	if got := s.auditNamed(owner, events)[0]; got.ActorName != "gus" {
		t.Errorf("the platform owner sees names, got %q", got.ActorName)
	}
	// A federated account's username is its opaque id: never shown as a name.
	if n := accountDisplayName(User{ID: "fed_x_1", Username: "fed_x_1"}); n != "" {
		t.Errorf("opaque id shown as a name: %q", n)
	}
	if n := accountDisplayName(User{ID: "fed_x_1", Username: "fed_x_1", Email: "a@acme.example"}); n != "a@acme.example" {
		t.Errorf("an SSO account is known by its address, got %q", n)
	}
}

func TestRefusedSSOIsAuditedWithoutCallerText(t *testing.T) {
	const planted = "planted by whoever opened the URL"
	for msg, want := range map[string]string{
		"access_denied: " + planted:         "refused",
		"token exchange failed: " + planted: "token_exchange_failed",
		"account disabled":                  "account_disabled",
	} {
		repo := &recordingAuditRepo{}
		s := &server{audit: repo}
		r := httptest.NewRequest(http.MethodGet, "/api/auth/sso/callback?error="+url.QueryEscape(planted), nil)
		s.auditSSORefusal(r, msg)
		if len(repo.recorded) != 1 {
			t.Fatalf("%q: %d records", msg, len(repo.recorded))
		}
		e := repo.recorded[0]
		if e.Method != audit.MethodLogin || e.Decision != "deny" || e.Detail["reason"] != want {
			t.Errorf("%q recorded as %+v", msg, e)
		}
		if b, _ := json.Marshal(e); strings.Contains(string(b), planted) {
			t.Errorf("%q: caller-chosen text was stored", msg)
		}
	}
}

func TestOpeningGrafanaOrNetBoxIsAudited(t *testing.T) {
	tenants, err := newTenantStore(filepath.Join(t.TempDir(), "tenants.json"))
	if err != nil {
		t.Fatal(err)
	}
	sign := func(c jwtClaims) string {
		c.Exp = time.Now().Add(time.Hour).Unix()
		tok, err := token.Sign(c, jwtSecret())
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	owner := sign(jwtClaims{Sub: "root", Role: RoleSuperAdmin, Tenant: TenantGlobal})
	open := func(tok, uri, dest string, times int) []AuditEvent {
		repo := &recordingAuditRepo{}
		s := &server{audit: repo, tenants: tenants, exportLimiter: ratelimit.New()}
		for i := 0; i < times; i++ {
			r := httptest.NewRequest(http.MethodGet, "/api/auth/osd-gate", nil)
			r.AddCookie(&http.Cookie{Name: osdCookieName, Value: tok})
			r.Header.Set("X-Original-URI", uri)
			if dest != "" {
				r.Header.Set("Sec-Fetch-Dest", dest)
			}
			s.handleOSDGate(httptest.NewRecorder(), r)
		}
		return repo.recorded
	}
	for uri, action := range map[string]string{"/grafana/d/abc?x=1": "grafana.opened", "/netbox/dcim/devices/": "netbox.opened"} {
		got := open(owner, uri, "document", 5)
		if len(got) != 1 || got[0].Actor != "root" || got[0].Detail["action"] != action {
			t.Errorf("%s: want one %s by root, got %+v", uri, action, got)
		} else if b, _ := json.Marshal(got[0]); strings.Contains(string(b), "abc") || strings.Contains(string(b), "dcim") {
			t.Errorf("the request line itself must not be stored: %s", b)
		}
	}
	for _, c := range []struct{ uri, dest string }{
		{"/grafana/api/ds/query", "empty"}, // a dashboard refreshing itself
		{"/grafana/public/app.js", "script"},
		{"/metrics", "document"},
		{"/somewhere/else", ""},
	} {
		if got := open(owner, c.uri, c.dest, 1); len(got) != 0 {
			t.Errorf("%s (%s) is not a person opening a tool: %+v", c.uri, c.dest, got)
		}
	}
	if got := open(sign(acme()), "/grafana/", "document", 1); len(got) != 0 {
		t.Errorf("a refused caller did not open anything: %+v", got)
	}
}

// Both nginx configs must tell the gate which page is being opened, and must
// set the header themselves rather than pass a browser's copy through.
func TestNginxTellsTheGateWhichToolIsOpened(t *testing.T) {
	for _, f := range []string{"default.conf", "default-mtls.conf"} {
		src, err := os.ReadFile(filepath.Join("..", "..", "deployment", "docker", "nginx", f))
		if err != nil {
			t.Fatal(err)
		}
		_, rest, ok := strings.Cut(string(src), "location = /__osd_auth {")
		block, _, _ := strings.Cut(rest, "}")
		if !ok || !strings.Contains(block, "proxy_set_header   X-Original-URI $request_uri;") {
			t.Errorf("%s: the gate does not set X-Original-URI", f)
		}
	}
}
