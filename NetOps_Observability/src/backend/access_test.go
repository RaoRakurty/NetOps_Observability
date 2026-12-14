// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"encoding/json"
	"net/http/httptest"
	"testing"
)

// seededIDs carries the OPAQUE ids minted for the reachability fixture, so tests
// assert on the canonical ids (not the slugs). Slugs ("acme-corp", "acme-prod",
// …) remain usable as references — they resolve to these ids — but results the
// system returns (reachable sets, principalTenant, audit event tenants) are keyed
// by the opaque id.
type seededIDs struct {
	org      string // opaque org id (slug "acme-corp")
	acmeProd string // opaque tenant id (slug "acme-prod")
	acmeDev  string // opaque tenant id (slug "acme-dev")
	globex   string // opaque tenant id (slug "globex"), in the Global org
}

// seedOrgTenants creates an org with two tenants for reachability tests and
// returns their opaque ids. Tenants are created under the opaque org id so the
// org-membership (ListByOrg) is canonical.
func seedOrgTenants(t *testing.T, s *server) seededIDs {
	t.Helper()
	org, err := s.orgs.Create("Acme Corp", "acme-corp", "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	prod, err := s.tenants.Create("Acme Prod", "acme-prod", "", "", org.ID)
	if err != nil {
		t.Fatal(err)
	}
	dev, err := s.tenants.Create("Acme Dev", "acme-dev", "", "", org.ID)
	if err != nil {
		t.Fatal(err)
	}
	glob, err := s.tenants.Create("Globex", "globex", "", "", "") // global org
	if err != nil {
		t.Fatal(err)
	}
	return seededIDs{org: org.ID, acmeProd: prod.ID, acmeDev: dev.ID, globex: glob.ID}
}

// TestReachMultiTenant: a principal bound to two tenants reaches both, no more.
func TestReachMultiTenant(t *testing.T) {
	s := newPBACTestServer(t)
	seedOrgTenants(t, s)
	// Tracker 300: every principal reference is the PRINCIPAL ID.
	sre, err := s.users.CreateFull(User{Username: "sre", Role: "operator", TenantID: "acme-prod"}, "Passw0rd!2345")
	if err != nil {
		t.Fatal(err)
	}
	s.backfillBindings() // gives sre its home binding at tenant:acme-prod
	// Grant a second tenant.
	if _, err := s.bindings.Add(RoleBinding{PrincipalID: sre.ID, RoleID: "operator", ScopeID: scopeTenant("globex"), Effect: EffectAllow}); err != nil {
		t.Fatal(err)
	}
	if !s.reachesTenant(sre.ID, "acme-prod") || !s.reachesTenant(sre.ID, "globex") {
		t.Error("sre should reach both bound tenants")
	}
	if s.reachesTenant(sre.ID, "acme-dev") {
		t.Error("sre must NOT reach acme-dev (no binding)")
	}
	got, all := s.accessibleTenants(sre.ID)
	if all || len(got) != 2 {
		t.Fatalf("accessibleTenants=%v all=%v, want 2 tenants", got, all)
	}
}

// TestOrgAdminReach: an org-admin bound at org scope reaches every tenant in the
// org but nothing outside it, and is reported by orgAdminOrgs.
func TestOrgAdminReach(t *testing.T) {
	s := newPBACTestServer(t)
	seedOrgTenants(t, s)
	if _, err := s.users.CreateFull(User{Username: "acme-boss", Role: "org-admin", TenantID: "acme-prod"}, "Passw0rd!2345"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.bindings.Add(RoleBinding{PrincipalID: "acme-boss", RoleID: "org-admin", ScopeID: scopeOrg("acme-corp"), Effect: EffectAllow}); err != nil {
		t.Fatal(err)
	}
	if !s.reachesTenant("acme-boss", "acme-prod") || !s.reachesTenant("acme-boss", "acme-dev") {
		t.Error("org-admin should reach all tenants in its org")
	}
	if s.reachesTenant("acme-boss", "globex") {
		t.Error("org-admin must NOT reach a tenant outside its org")
	}
	if !s.isOrgAdminOf("acme-boss", "acme-corp") {
		t.Error("acme-boss should be org-admin of acme-corp")
	}
	got, all := s.accessibleTenants("acme-boss")
	if all || len(got) != 2 {
		t.Fatalf("org-admin accessibleTenants=%v all=%v, want acme-prod+acme-dev", got, all)
	}
}

// TestDenyWins: a deny at tenant scope blocks even with a covering org allow.
func TestDenyWins(t *testing.T) {
	s := newPBACTestServer(t)
	seedOrgTenants(t, s)
	if _, err := s.users.CreateFull(User{Username: "boss", Role: "org-admin", TenantID: "acme-prod"}, "Passw0rd!2345"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.bindings.Add(RoleBinding{PrincipalID: "boss", RoleID: "org-admin", ScopeID: scopeOrg("acme-corp")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.bindings.Add(RoleBinding{PrincipalID: "boss", RoleID: "org-admin", ScopeID: scopeTenant("acme-dev"), Effect: EffectDeny}); err != nil {
		t.Fatal(err)
	}
	if s.reachesTenant("boss", "acme-dev") {
		t.Error("deny at tenant:acme-dev must override the org allow")
	}
	if !s.reachesTenant("boss", "acme-prod") {
		t.Error("acme-prod still reachable via org allow")
	}
}

// TestSwitcherNonOwner: the generalized switcher honors a non-owner's selection
// only for a tenant it reaches; behaviour-preserving for single-tenant users.
func TestSwitcherNonOwner(t *testing.T) {
	s := newPBACTestServer(t)
	seed := seedOrgTenants(t, s)
	if _, err := s.users.CreateFull(User{Username: "sre", Role: "operator", TenantID: "acme-prod"}, "Passw0rd!2345"); err != nil {
		t.Fatal(err)
	}
	s.backfillBindings()
	if _, err := s.bindings.Add(RoleBinding{PrincipalID: "sre", RoleID: "operator", ScopeID: scopeTenant("globex")}); err != nil {
		t.Fatal(err)
	}
	c := jwtClaims{Sub: "sre", Role: "operator", Tenant: "acme-prod"}

	// Switch to a reachable tenant via its SLUG → effective tenant rewritten to the
	// opaque id (still scoped, never cross).
	r := httptest.NewRequest("GET", "/x?as_tenant=globex", nil)
	got := s.withActingTenant(r, c)
	if tn, cross := principalTenant(got); tn != seed.globex || cross {
		t.Errorf("switch to reachable tenant: scope=(%q,%v), want (%s,false)", tn, cross, seed.globex)
	}
	// Switch to an unreachable tenant → ignored (stays home).
	r2 := httptest.NewRequest("GET", "/x?as_tenant=acme-dev", nil)
	if got := s.withActingTenant(r2, c); got.Tenant != "acme-prod" {
		t.Errorf("switch to unreachable tenant should be ignored, got %q", got.Tenant)
	}
	// Resolved scope of the home claim (no override) is the home tenant, not cross.
	if tn, cross := principalTenant(c); tn != "acme-prod" || cross {
		t.Errorf("home scope = (%q,%v), want (acme-prod,false)", tn, cross)
	}
}

// TestBindingsAPINoEscalation: an org-admin can grant within its org but cannot
// grant super-admin, platform scope, or into another org. The platform owner can.
func TestBindingsAPINoEscalation(t *testing.T) {
	srv := newTestServer(t)
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	// platform owner builds an org + tenant + an org-admin user, and grants the
	// org-admin its org binding.
	if st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Acme Corp"}); st != 201 {
		t.Fatalf("create org: %d %s", st, b)
	}
	if st, _ := do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Acme Prod", "org_id": "acme-corp"}); st != 201 {
		t.Fatal("create tenant")
	}
	// Tracker 300: a binding names the PRINCIPAL ID the create response returns.
	bossID := createUserID(t, srv, admin, map[string]any{
		"username": "boss", "password": "Passw0rd!2345", "role": "org-admin", "tenant_id": "acme-prod",
	})
	if st, b := do(t, srv, "POST", "/api/bindings", admin, map[string]any{
		"principal_id": bossID, "role_id": "org-admin", "scope_id": "org:acme-corp",
	}); st != 201 {
		t.Fatalf("grant org-admin binding: %d %s", st, b)
	}
	// a target user to receive grants
	aliceID := createUserID(t, srv, admin, map[string]any{
		"username": "alice", "password": "Passw0rd!2345", "role": "operator", "tenant_id": "acme-prod",
	})

	boss := login(t, srv, "boss", "Passw0rd!2345").Token

	// org-admin grants operator within its org → allowed.
	if st, b := do(t, srv, "POST", "/api/bindings", boss, map[string]any{
		"principal_id": aliceID, "role_id": "operator", "scope_id": "tenant:acme-prod",
	}); st != 201 {
		t.Errorf("org-admin grant within org: got %d, want 201: %s", st, b)
	}
	// org-admin tries to grant super-admin → forbidden (no escalation).
	if st, _ := do(t, srv, "POST", "/api/bindings", boss, map[string]any{
		"principal_id": aliceID, "role_id": "super-admin", "scope_id": "tenant:acme-prod",
	}); st != 403 {
		t.Errorf("org-admin grant super-admin: got %d, want 403", st)
	}
	// org-admin tries platform scope → forbidden.
	if st, _ := do(t, srv, "POST", "/api/bindings", boss, map[string]any{
		"principal_id": aliceID, "role_id": "operator", "scope_id": "platform",
	}); st != 403 {
		t.Errorf("org-admin grant at platform: got %d, want 403", st)
	}
	// org-admin tries another org's tenant (global org's globex) → forbidden/bad.
	if st, _ := do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Globex"}); st != 201 {
		t.Fatal("create globex")
	}
	if st, _ := do(t, srv, "POST", "/api/bindings", boss, map[string]any{
		"principal_id": aliceID, "role_id": "operator", "scope_id": "tenant:globex",
	}); st != 403 {
		t.Errorf("org-admin grant into another org: got %d, want 403", st)
	}

	// /api/me for alice now shows acme-prod accessible (home), not all.
	alice := login(t, srv, "alice", "Passw0rd!2345").Token
	_, b := do(t, srv, "GET", "/api/auth/me", alice, nil)
	var me struct {
		AccessibleTenants []string `json:"accessible_tenants"`
		AllTenants        bool     `json:"all_tenants"`
	}
	_ = json.Unmarshal(b, &me)
	if me.AllTenants || len(me.AccessibleTenants) == 0 {
		t.Errorf("alice /me accessible=%v all=%v, want a bounded set", me.AccessibleTenants, me.AllTenants)
	}
}

// An administrator of one tenant, invited to only READ another, is a reader
// there: the role comes from the grant in the tenant, never from home.
func TestRoleDoesNotTravelToAnotherTenant(t *testing.T) {
	srv, s := newTestServerState(t)
	seed := seedOrgTenants(t, s)
	boss, err := s.users.CreateFull(User{Username: "boss", Role: RoleSuperAdmin, TenantID: seed.acmeProd}, "Passw0rd!2345")
	if err != nil {
		t.Fatal(err)
	}
	s.backfillBindings()
	if _, err := s.bindings.Add(RoleBinding{PrincipalID: boss.ID, RoleID: RoleReadOnly, ScopeID: scopeTenant(seed.globex), Effect: EffectAllow}); err != nil {
		t.Fatal(err)
	}
	tok := login(t, srv, "boss", "Passw0rd!2345").Token
	role := func(tenant string) string {
		st, b := do(t, srv, "GET", "/api/auth/permissions?as_tenant="+tenant, tok, nil)
		var out struct {
			Role string `json:"role"`
		}
		if err := json.Unmarshal(b, &out); err != nil || st != 200 {
			t.Fatalf("permissions in %s: %d %s", tenant, st, b)
		}
		return out.Role
	}
	if r := role(seed.acmeProd); r != RoleSuperAdmin {
		t.Errorf("role at home = %q", r)
	}
	if r := role(seed.globex); r != RoleReadOnly {
		t.Errorf("role in the other tenant = %q, want the one granted there", r)
	}
	// A tenant with no grant is not entered at all.
	if r := role(seed.acmeDev); r != RoleSuperAdmin {
		t.Errorf("an unreachable tenant must leave the caller at home, got %q", r)
	}
	if st, b := do(t, srv, "POST", "/api/sites?as_tenant="+seed.globex, tok, map[string]any{"name": "x", "lat": 1, "lng": 1}); st != 403 {
		t.Errorf("a reader created a site in the other tenant: %d %s", st, b)
	}
	// The security settings name their tenant in the address, so the caller can
	// stay at home, where it IS an administrator.
	for _, scope := range []string{seed.globex, "globex"} {
		if st, b := do(t, srv, "PUT", "/api/security-settings?scope="+scope, tok, map[string]any{}); st != 403 {
			t.Errorf("a reader changed the other tenant's security settings: %d %s", st, b)
		}
	}
	if st, b := do(t, srv, "GET", "/api/security-settings?scope="+seed.acmeProd, tok, nil); st != 200 {
		t.Errorf("its own security settings: %d %s", st, b)
	}
}

// A switch can only narrow: never a platform owner, and never an API key past
// its own scopes.
func TestTenantSwitchNeverWidens(t *testing.T) {
	s := newPBACTestServer(t)
	seed := seedOrgTenants(t, s)
	grant := func(principal, role, tenant string) {
		t.Helper()
		if _, err := s.bindings.Add(RoleBinding{PrincipalID: principal, RoleID: role, ScopeID: scopeTenant(tenant), Effect: EffectAllow}); err != nil {
			t.Fatal(err)
		}
	}
	act := func(c jwtClaims, tenant string) jwtClaims {
		return s.withActingTenant(httptest.NewRequest("GET", "/x?as_tenant="+tenant, nil), c)
	}
	grant("boss", RoleSuperAdmin, TenantGlobal)
	if got := act(jwtClaims{Sub: "boss", Role: RoleSuperAdmin, Tenant: seed.acmeProd}, TenantGlobal); isPlatformOwner(got) {
		t.Errorf("a tenant switch made a platform owner: %+v", got)
	}
	key := jwtClaims{Sub: "apikey:k1", Role: RoleReadOnly, Tenant: seed.acmeProd}
	grant(key.Sub, RoleSuperAdmin, seed.globex)
	if got := act(key, seed.globex); got.Tenant != seed.globex || got.Role != RoleReadOnly {
		t.Errorf("a read key must stay a read key: %+v", got)
	}
	key = jwtClaims{Sub: "apikey:k2", Role: RoleOperator, Tenant: seed.acmeProd}
	grant(key.Sub, RoleReadOnly, seed.globex)
	if got := act(key, seed.globex); got.Tenant != seed.acmeProd {
		t.Errorf("a key with more than the grant allows must stay home: %+v", got)
	}
}
