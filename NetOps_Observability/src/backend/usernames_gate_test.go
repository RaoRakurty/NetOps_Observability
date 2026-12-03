// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// usernames_gate_test.go — the username role gate (owner decision 2026-12-03,
// closing INVARIANTS §22 "a role with explore:read and no security need cannot
// read usernames"): only an administrator or the security/compliance role
// (Auditor) sees the device accounts in log lines and the change feed. Every
// other role holding explore:read reads the same lines with the person masked —
// on the search, on the export, and on the change feed.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func auditorAcme() jwtClaims  { return jwtClaims{Sub: "aud@acme", Role: RoleAuditor, Tenant: "acme"} }
func orgAdminAcme() jwtClaims { return jwtClaims{Sub: "oa@acme", Role: RoleOrgAdmin, Tenant: "acme"} }

func TestUsernameGateWhoMaySee(t *testing.T) {
	s := idpServer(t)
	for name, tc := range map[string]struct {
		c    jwtClaims
		want bool
	}{
		"operator":    {acme(), false},
		"read-only":   {jwtClaims{Sub: "r@acme", Role: RoleReadOnly, Tenant: "acme"}, false},
		"auditor":     {auditorAcme(), true},
		"org admin":   {orgAdminAcme(), true},
		"super admin": {superA(), true},
		"unknown":     {jwtClaims{Sub: "x", Role: "no-such-role", Tenant: "acme"}, false},
	} {
		if got := s.canSeeUsernames(tc.c); got != tc.want {
			t.Errorf("%s: canSeeUsernames = %v, want %v", name, got, tc.want)
		}
	}
	var nilSrv *server
	if nilSrv.canSeeUsernames(superA()) {
		t.Error("a server with no role store let a caller see usernames")
	}
}

// The search masks the person for an operator and keeps the line; an auditor
// and an org admin read it whole.
func TestUsernameGateOnLogSearch(t *testing.T) {
	idpStartFakeOS(t)
	s := idpServer(t)
	search := func(c jwtClaims) string {
		w := httptest.NewRecorder()
		s.handleLogsSearch(w, req(http.MethodPost, "/api/logs/search", `{"signal":"syslog","query":"*"}`, c))
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	body := search(acme())
	if strings.Contains(body, idpFixtureUser) {
		t.Fatalf("an operator read a device username: %s", body)
	}
	if !strings.Contains(body, "created new session") {
		t.Fatalf("the gate destroyed the line: %s", body)
	}
	for name, c := range map[string]jwtClaims{"auditor": auditorAcme(), "org admin": orgAdminAcme()} {
		if body := search(c); !strings.Contains(body, idpFixtureUser) {
			t.Errorf("%s: D7 keeps usernames for the security roles, but the line was masked: %s", name, body)
		}
	}
}

// The export carries the same gate, frozen in the spec.
func TestUsernameGateOnLogExport(t *testing.T) {
	idpStartFakeOS(t)
	s := idpServer(t)
	export := func(c jwtClaims) string {
		w := httptest.NewRecorder()
		s.handleLogsExport(w, req(http.MethodGet, "/api/logs/export?signal=syslog&format=csv&mode=sync", "", c))
		if w.Code != http.StatusOK {
			t.Fatalf("status %d: %s", w.Code, w.Body.String())
		}
		return w.Body.String()
	}
	if body := export(acme()); strings.Contains(body, idpFixtureUser) || !strings.Contains(body, "created new session") {
		t.Fatalf("operator export: %s", body)
	}
	if body := export(auditorAcme()); !strings.Contains(body, idpFixtureUser) {
		t.Fatalf("auditor export lost the account: %s", body)
	}
	if spec := s.exportSpecFor(acme(), "*", "", "", "syslog", "csv"); !spec.MaskUsernames {
		t.Fatal("an operator's frozen export spec does not carry the gate (a queued export would leak)")
	}
	if spec := s.exportSpecFor(auditorAcme(), "*", "", "", "syslog", "csv"); spec.MaskUsernames {
		t.Fatal("an auditor's export spec masks usernames")
	}
}
