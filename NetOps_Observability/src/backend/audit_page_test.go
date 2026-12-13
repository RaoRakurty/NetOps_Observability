// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// audit_page_test.go — what the Audit Log page reads (owner 2026-12-13): who,
// in which role, signed in how, in which tenant, did what to what; and the
// filters and the download over it.

import (
	"encoding/csv"
	"encoding/json"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/audit"
)

// auditViewRows is one record of each sort, newest first.
func auditViewRows(tenant string) []AuditEvent {
	now := time.Now().UTC().Truncate(time.Millisecond)
	rows := []AuditEvent{
		{ID: "keys", Actor: "u_1", Method: "POST", Path: "/api/devices/r1/ssh/sessions/input", Decision: "allow"},
		{ID: "hook", Method: "POST", Path: "/api/internal/vmalert/api/v2/alerts", Decision: "allow"},
		{ID: "knock", Method: "POST", Path: "/api/internal/vmalert/api/v2/alerts", Decision: "deny"},
		{ID: "change", Actor: "u_1", Method: "PUT", Path: "/api/roles/noc", Decision: "allow"},
		{ID: "refused-change", Actor: "u_2", Method: "PUT", Path: "/api/roles/noc", Decision: "deny"},
		{ID: "started", Actor: "u_1", Method: "SESSION", Path: "/session/SESSION_CREATED", Decision: "allow"},
		{ID: "renewed", Actor: "u_1", Method: "SESSION", Path: "/session/SESSION_REFRESHED", Decision: "allow"},
		{ID: "expired", Actor: "u_1", Method: "SESSION", Path: "/session/SESSION_IDLE_EXPIRED", Decision: "deny"},
		{ID: "login", Method: "POST", Path: "/api/auth/login", Decision: "allow"},
		{ID: "refused-login", Method: "POST", Path: "/api/auth/login", Decision: "deny", Detail: map[string]any{"account": "u_1"}},
		{ID: "file", Actor: "u_2", Method: "DOWNLOAD", Path: "/api/x", Decision: "allow"},
		{ID: "grafana", Actor: "u_2", Method: "CONSOLE", Path: "/grafana", Decision: "allow"},
		{ID: "search", Actor: "u_1", Method: "LOG_READ", Path: "/api/logs/search", Decision: "allow"},
		{ID: "ask", Actor: "u_1", Method: "POST", Path: "/api/ai/ask", Decision: "allow"},
		{ID: "worker", Actor: "system:config-backup", Method: "WORKER", Path: "/api/devices/r1/config/backup", Decision: "error"},
	}
	for i := range rows {
		rows[i].Tenant, rows[i].Time = tenant, now.Add(-time.Duration(i)*time.Second)
	}
	return rows
}

// checkAuditView runs the same expectations against either backend, so the Go
// and the SQL spelling of every filter cannot drift apart.
func checkAuditView(t *testing.T, repo audit.Repo, tenant string) {
	t.Helper()
	for _, e := range auditViewRows(tenant) {
		if err := repo.RecordStrict(e); err != nil {
			t.Fatal(err)
		}
	}
	all := "keys hook knock change refused-change started renewed expired login refused-login file grafana search ask worker"
	for _, c := range []struct {
		name string
		q    auditQuery
		want string
	}{
		{"the trail is complete", auditQuery{}, all},
		{"routine hidden", auditQuery{HideRoutine: true}, "knock change refused-change started expired refused-login file grafana search ask worker"},
		{"the page's first view", auditQuery{HideRoutine: true, Kinds: []audit.Kind{audit.KindChange, audit.KindSignIn, audit.KindAccess}},
			"knock change refused-change started expired refused-login file grafana"},
		{"reads", auditQuery{Kinds: []audit.Kind{audit.KindRead}}, "search ask"},
		{"background", auditQuery{Kinds: []audit.Kind{audit.KindSystem}}, "hook worker"},
		{"refused", auditQuery{Result: audit.ResultRefused}, "knock refused-change refused-login worker"},
		{"accepted", auditQuery{Result: audit.ResultAccepted, Kinds: []audit.Kind{audit.KindSignIn}}, "started renewed expired login"},
		{"one account, a sign-in it did not make included", auditQuery{Account: "u_1", HideRoutine: true},
			"change started expired refused-login search ask"},
		{"an account that is SQL", auditQuery{Account: "u_1' OR '1'='1"}, ""},
	} {
		want := strings.Fields(c.want)
		c.q.Limit = 100
		got, err := repo.List(tenant, false, c.q)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		ids := make([]string, len(got))
		for i, e := range got {
			ids[i] = e.ID
		}
		if strings.Join(ids, " ") != c.want {
			t.Errorf("%s:\n got %v\nwant %v", c.name, ids, want)
		}
		if n := repo.Count(tenant, false, c.q); n != len(want) {
			t.Errorf("%s: total %d, want %d", c.name, n, len(want))
		}
		if leak, err := repo.List("another-tenant", false, c.q); err != nil || len(leak) != 0 {
			t.Errorf("%s: CROSS-TENANT LEAK: %v %v", c.name, leak, err)
		}
	}
}

func TestAuditViewFileStore(t *testing.T) {
	_, s := newTestServerState(t)
	checkAuditView(t, s.audit, "audit-view-test")
}

func TestPgAuditView(t *testing.T) {
	_, repo := auditRetentionFixture(t)
	checkAuditView(t, repo, auditRetentionTenant)
}

func TestAuditPageNamesUserRoleSignInAndTenant(t *testing.T) {
	srv, s := newTestServerState(t)
	s.governance = newTenantGovernanceStore(filepath.Join(t.TempDir(), "governance.json"))
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	st, b := do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Acme Retail"})
	if st != http.StatusCreated {
		t.Fatalf("tenant: %d %s", st, b)
	}
	acmeID := idOf(t, b)
	if st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{"username": "dana", "password": "Passw0rd!2345",
		"role": RoleSuperAdmin, "tenant_id": acmeID, "display_name": "Dana Lee"}); st != http.StatusCreated && st != http.StatusOK {
		t.Fatalf("user: %d %s", st, b)
	}
	dana := login(t, srv, "dana", "Passw0rd!2345")
	if st, b = do(t, srv, "PUT", "/api/settings/required-tags", dana.Token, map[string]any{"required_tags": []string{"site"}}); st != http.StatusOK {
		t.Fatalf("change: %d %s", st, b)
	}
	var danaID string
	for _, e := range auditList(t, s, acmeID, false, auditQuery{Limit: 100}) {
		if e.Method == "PUT" && e.Path == "/api/settings/required-tags" && e.Actor != "" {
			danaID = e.Actor
			if e.Role != RoleSuperAdmin || e.SignIn != audit.SignInPassword {
				t.Errorf("the stored record must say how: role %q sign-in %q", e.Role, e.SignIn)
			}
		}
	}
	if danaID == "" {
		t.Fatal("the change is not in the trail")
	}
	// A record from before roles were stored: today's role, marked as today's.
	old := AuditEvent{ID: "old", Time: time.Now().Add(-time.Hour), Actor: danaID, Tenant: acmeID, Method: "PUT", Path: "/api/x", Decision: "allow"}
	row := s.auditNamed(jwtClaims{Sub: danaID, Role: RoleSuperAdmin, Tenant: acmeID}, []AuditEvent{old})[0]
	if row.Role != RoleSuperAdmin || !row.RoleIsCurrent || row.ActorName != "Dana Lee" || row.ActorUsername != "dana" || row.TenantName != "Acme Retail" {
		t.Errorf("old record: %+v", row)
	}

	// The page, as Dana: her tenant by name, and nobody else's rows.
	var page []map[string]any
	st, b = do(t, srv, "GET", "/api/audit?limit=500&routine=hide&kind=change,signin,access", dana.Token, nil)
	if st != http.StatusOK || json.Unmarshal(b, &page) != nil || len(page) == 0 {
		t.Fatalf("page: %d %s", st, b)
	}
	for _, r := range page {
		if r["tenant_name"] != "Acme Retail" {
			t.Errorf("CROSS-TENANT LEAK or raw tenant id: %v", r)
		}
	}

	// The file carries the same scope, and taking it is recorded.
	file := func(tok, format string) (*http.Response, string) {
		t.Helper()
		rq, err := http.NewRequest(http.MethodGet, srv.URL+"/api/audit?format="+format, nil)
		if err != nil {
			t.Fatal(err)
		}
		rq.Header.Set("Authorization", "Bearer "+tok)
		resp, err := http.DefaultClient.Do(rq)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			t.Fatal(err)
		}
		return resp, string(body)
	}
	resp, body := file(dana.Token, "csv")
	rows, err := csv.NewReader(strings.NewReader(body)).ReadAll()
	if err != nil || len(rows) < 2 || !strings.Contains(resp.Header.Get("Content-Disposition"), ".csv") {
		t.Fatalf("csv: %v %s", err, body)
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[h] = i
	}
	for _, r := range rows[1:] {
		if r[col["tenant"]] != "Acme Retail" {
			t.Errorf("CROSS-TENANT LEAK in the file: %v", r)
		}
	}
	if resp, body = file(dana.Token, "json"); resp.StatusCode != http.StatusOK || !json.Valid([]byte(body)) || strings.Contains(body, `"tenant_name":"Provider"`) {
		t.Errorf("json: %d %s", resp.StatusCode, body)
	}
	if resp, _ = file(dana.Token, "xlsx"); resp.StatusCode != http.StatusBadRequest {
		t.Errorf("unknown format: %d", resp.StatusCode)
	}
	if findRow(auditRows(t, srv, dana.Token), func(_, d map[string]any) bool { return d["action"] == "audit.export" }) == nil {
		t.Error("taking a copy of the trail must be in the trail")
	}
	for _, bad := range []string{"kind=everything", "result=maybe", "routine=1", "colour=red"} {
		if st, _ = do(t, srv, "GET", "/api/audit?"+bad, admin, nil); st != http.StatusBadRequest {
			t.Errorf("?%s: %d, want 400", bad, st)
		}
	}
}

func TestAuditSignInFollowsTheAccount(t *testing.T) {
	for src, want := range map[string]string{"": "password", "local": "password", "oidc": "sso", "saml": "sso", "LDAP": "ldap", "tacacs": "tacacs"} {
		if got := userIdentity(User{AuthSource: src, Role: RoleOperator}); got.SignIn != want || got.Role != RoleOperator {
			t.Errorf("%q: %+v, want %s", src, got, want)
		}
	}
	if u := accountUsername(User{ID: "u_1", Username: "fed_acme_91ab", Email: "dana@acme.example"}); u != "dana@acme.example" {
		t.Errorf("a federated account's opaque handle must not be shown: %q", u)
	}
}

func TestAuditClientIsShortPrintableText(t *testing.T) {
	r := req("GET", "/api/x", "", acme())
	r.Header["User-Agent"] = []string{"curl\r\nX: 1" + strings.Repeat("é", 400)}
	if got := auditClient(r); strings.ContainsAny(got, "\r\n") || len([]rune(got)) != 256 {
		t.Errorf("%q", got)
	}
}
