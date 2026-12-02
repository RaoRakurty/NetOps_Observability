// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// nlquery_alias_test.go — the alias API and resolution endpoint (tracker 337
// N-C2), §3a end to end: own-only list, a foreign alias deletes as 404, a
// smuggled tenant field is refused, an alias may only point at an entity the
// caller can see, a Global view cannot write, and resolution never crosses
// tenants — tenant B saying "DFW" resolves nothing of tenant A's.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netops/backend/internal/entityalias"
	"netops/backend/internal/nlquery/catalog"
	"netops/backend/internal/nlquery/resolve"
)

type memAliasColl struct{ m map[string]entityalias.Alias }

func (c *memAliasColl) All(t string, cross bool) []entityalias.Alias {
	var out []entityalias.Alias
	for _, a := range c.m {
		if cross || a.TenantID == t {
			out = append(out, a)
		}
	}
	return out
}
func (c *memAliasColl) Get(t string, cross bool, id string) (entityalias.Alias, bool) {
	a, ok := c.m[t+"\x00"+id]
	return a, ok
}
func (c *memAliasColl) Upsert(a entityalias.Alias) error {
	c.m[a.TenantID+"\x00"+a.Key()] = a
	return nil
}
func (c *memAliasColl) Delete(t string, _ bool, id string) bool {
	if _, ok := c.m[t+"\x00"+id]; !ok {
		return false
	}
	delete(c.m, t+"\x00"+id)
	return true
}

func aliasFixture(t *testing.T) (*server, jwtClaims, jwtClaims) {
	t.Helper()
	s, a, b := nlqFixture(t) // dev-a (t-a) and dev-b (t-b), both labelled site dfw-hq
	cat := catalog.MustLoad()
	s.nlqCatalog = cat
	s.nlqAliases = &entityalias.Store{C: &memAliasColl{m: map[string]entityalias.Alias{}},
		Pending: &memAliasColl{m: map[string]entityalias.Alias{}}, Cat: cat}
	sites, err := newSitesStore(t.TempDir() + "/sites.json")
	if err != nil {
		t.Fatal(err)
	}
	s.sites = sites
	for _, st := range []Site{{TenantID: "t-a", Slug: "dfw-hq", Name: "Dallas HQ"}, {TenantID: "t-b", Slug: "dfw-hq", Name: "Dallas HQ"}} {
		if _, err := s.sites.Upsert(st); err != nil {
			t.Fatal(err)
		}
	}
	a.Role, b.Role = "admin", "admin"
	return s, a, b
}

func aliasCall(t *testing.T, s *server, c jwtClaims, method, target, body string) (int, string) {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r = r.WithContext(context.WithValue(r.Context(), userCtxKey, c))
	w := httptest.NewRecorder()
	switch {
	case strings.HasPrefix(target, "/api/ai/entities/resolve"):
		s.handleAIEntityResolve(w, r)
	case strings.HasPrefix(target, "/api/ai/aliases/"):
		s.handleAIAliasReview(w, r)
	default:
		s.handleAIAliases(w, r)
	}
	return w.Code, w.Body.String()
}

// aliasReviewer is a second administrator of c's own workspace.
func aliasReviewer(c jwtClaims) jwtClaims {
	r := c
	r.Sub = c.Sub + "-reviewer"
	r.Role = "admin"
	return r
}

// aliasPutApproved proposes a typed name as c (owner O12: it waits) and has a
// second administrator of the same workspace approve it. Returns the approve
// call's answer.
func aliasPutApproved(t *testing.T, s *server, c jwtClaims, body string) (int, string) {
	t.Helper()
	code, out := aliasCall(t, s, c, http.MethodPut, "/api/ai/aliases", body)
	if code != http.StatusAccepted {
		return code, out
	}
	var req struct {
		EntityType string `json:"entity_type"`
		Alias      string `json:"alias"`
	}
	if err := json.Unmarshal([]byte(body), &req); err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(req)
	return aliasCall(t, s, aliasReviewer(c), http.MethodPost, "/api/ai/aliases/approve", string(b))
}

func TestAliasAPIIsTenantIsolated(t *testing.T) {
	s, a, b := aliasFixture(t)
	if code, body := aliasPutApproved(t, s, a, `{"entity_type":"site","entity_id":"site:dfw-hq","alias":"DFW"}`); code != 200 {
		t.Fatalf("tenant A put: %d %s", code, body)
	}
	_, body := aliasCall(t, s, b, http.MethodGet, "/api/ai/aliases", "")
	if strings.Contains(body, "DFW") {
		t.Fatalf("tenant B listed tenant A's alias: %s", body)
	}
	if code, _ := aliasCall(t, s, b, http.MethodDelete, "/api/ai/aliases?entity_type=site&alias=DFW", ""); code != http.StatusNotFound {
		t.Fatalf("tenant B deleting tenant A's alias = %d, want 404", code)
	}
	_, body = aliasCall(t, s, a, http.MethodGet, "/api/ai/aliases", "")
	if !strings.Contains(body, `"alias":"DFW"`) {
		t.Fatalf("tenant A's alias must survive B's delete attempt: %s", body)
	}
}

func TestAliasAPIRefuses(t *testing.T) {
	s, a, _ := aliasFixture(t)
	cases := map[string]struct {
		claims jwtClaims
		body   string
		code   int
	}{
		"smuggled tenant":   {a, `{"entity_type":"site","entity_id":"site:dfw-hq","alias":"X","tenant_id":"t-b"}`, http.StatusBadRequest},
		"foreign device":    {a, `{"entity_type":"device","entity_id":"device:dev-b","alias":"their box"}`, http.StatusNotFound},
		"unknown site":      {a, `{"entity_type":"site","entity_id":"site:nowhere","alias":"nowhere"}`, http.StatusNotFound},
		"bad id form":       {a, `{"entity_type":"site","entity_id":"device:dev-a","alias":"x"}`, http.StatusBadRequest},
		"global view write": {jwtClaims{Sub: "owner", Role: "super-admin"}, `{"entity_type":"provider","entity_id":"provider:comcast","alias":"CMCSA"}`, http.StatusBadRequest},
	}
	for name, c := range cases {
		if code, body := aliasCall(t, s, c.claims, http.MethodPut, "/api/ai/aliases", c.body); code != c.code {
			t.Errorf("%s: got %d %s, want %d", name, code, body, c.code)
		}
	}
	// A provider is a tenant-scoped name the alias defines — no visibility check.
	if code, body := aliasPutApproved(t, s, a, `{"entity_type":"provider","entity_id":"provider:comcast","alias":"Comcast"}`); code != 200 {
		t.Fatalf("provider alias: %d %s", code, body)
	}
}

func TestResolveNeverCrossesTenants(t *testing.T) {
	s, a, b := aliasFixture(t)
	if code, body := aliasPutApproved(t, s, a, `{"entity_type":"site","entity_id":"site:dfw-hq","alias":"Big D"}`); code != 200 {
		t.Fatalf("put: %d %s", code, body)
	}
	decode := func(body string) resolve.Result {
		var r resolve.Result
		if err := json.Unmarshal([]byte(body), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}
	_, body := aliasCall(t, s, a, http.MethodPost, "/api/ai/entities/resolve", `{"text":"big d"}`)
	if r := decode(body); len(r.Refs) != 1 || r.Refs[0].EntityID != "site:dfw-hq" || r.Refs[0].Method != resolve.MethodTenantAlias {
		t.Fatalf("tenant A resolve = %s", body)
	}
	_, body = aliasCall(t, s, b, http.MethodPost, "/api/ai/entities/resolve", `{"text":"big d"}`)
	if r := decode(body); len(r.Refs) != 0 {
		t.Fatalf("tenant B resolved tenant A's alias: %s", body)
	}
	// Inventory names resolve only within the caller's own devices.
	_, body = aliasCall(t, s, b, http.MethodPost, "/api/ai/entities/resolve", `{"text":"edge-a","types":["device"]}`)
	if r := decode(body); len(r.Refs) != 0 {
		t.Fatalf("tenant B resolved tenant A's device name: %s", body)
	}
	if code, _ := aliasCall(t, s, a, http.MethodPost, "/api/ai/entities/resolve", `{"text":"x","types":["planet"]}`); code != http.StatusBadRequest {
		t.Fatal("an unknown entity type must be refused")
	}
}

func TestNLRoutesAre503WithoutACatalog(t *testing.T) {
	s, a, _ := nlqFixture(t)
	s.nlqCatalog = nil
	if code, _ := aliasCall(t, s, a, http.MethodGet, "/api/ai/aliases", ""); code != http.StatusServiceUnavailable {
		t.Fatalf("got %d", code)
	}
}

// aliasList decodes GET /api/ai/aliases.
type aliasListBody struct {
	Aliases    []entityalias.Alias `json:"aliases"`
	Pending    []entityalias.Alias `json:"pending"`
	You        string              `json:"you"`
	CanApprove bool                `json:"can_approve"`
}

func aliasList(t *testing.T, s *server, c jwtClaims) aliasListBody {
	t.Helper()
	code, body := aliasCall(t, s, c, http.MethodGet, "/api/ai/aliases", "")
	if code != http.StatusOK {
		t.Fatalf("list as %s: %d %s", c.Sub, code, body)
	}
	var out aliasListBody
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func resolvesDFW(t *testing.T, s *server, c jwtClaims) bool {
	t.Helper()
	_, body := aliasCall(t, s, c, http.MethodPost, "/api/ai/entities/resolve", `{"text":"dfw","types":["site"]}`)
	var r resolve.Result
	if err := json.Unmarshal([]byte(body), &r); err != nil {
		t.Fatal(err)
	}
	for _, ref := range r.Refs {
		if ref.Method == resolve.MethodTenantAlias {
			return true
		}
	}
	return false
}

const dfwBody = `{"entity_type":"site","entity_id":"site:dfw-hq","alias":"DFW"}`
const dfwKey = `{"entity_type":"site","alias":"DFW"}`

// Owner O12: a typed name waits for a second administrator, exactly like a
// learned name. Until then Iris never reads it.
func TestTypedNameWaitsForASecondAdministrator(t *testing.T) {
	s, a, _ := aliasFixture(t)
	reviewer := aliasReviewer(a)

	code, body := aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", dfwBody)
	if code != http.StatusAccepted || !strings.Contains(body, `"state":"waiting_for_second_administrator"`) {
		t.Fatalf("propose: %d %s", code, body)
	}
	l := aliasList(t, s, a)
	if len(l.Aliases) != 0 || len(l.Pending) != 1 || l.Pending[0].CreatedBy != a.Sub || l.You != a.Sub {
		t.Fatalf("after propose: %+v", l)
	}
	if resolvesDFW(t, s, a) {
		t.Fatal("a pending name reached Iris")
	}

	// Nobody approves their own; an API key and a non-administrator cannot.
	if code, body := aliasCall(t, s, a, http.MethodPost, "/api/ai/aliases/approve", dfwKey); code != http.StatusForbidden {
		t.Fatalf("self-approval: %d %s", code, body)
	}
	bot := jwtClaims{Sub: "apikey:ops-bot", Tenant: a.Tenant, Role: "admin"}
	if code, body := aliasCall(t, s, bot, http.MethodPost, "/api/ai/aliases/approve", dfwKey); code != http.StatusForbidden {
		t.Fatalf("API-key approval: %d %s", code, body)
	}
	op := jwtClaims{Sub: "u-op", Tenant: a.Tenant, Role: "operator"}
	if code, body := aliasCall(t, s, op, http.MethodPost, "/api/ai/aliases/approve", dfwKey); code != http.StatusForbidden {
		t.Fatalf("non-administrator approval: %d %s", code, body)
	}
	if l := aliasList(t, s, op); l.CanApprove {
		t.Fatal("a non-administrator is told they can approve")
	}
	// A colleague's competing draft for the same name waits its turn.
	if code, _ := aliasCall(t, s, reviewer, http.MethodPut, "/api/ai/aliases", `{"entity_type":"site","entity_id":"site:dfw-hq","alias":"dfw"}`); code != http.StatusConflict {
		t.Fatalf("competing proposal: %d, want 409", code)
	}
	if resolvesDFW(t, s, a) || len(aliasList(t, s, a).Aliases) != 0 {
		t.Fatal("a refused approval activated the name")
	}

	// The second administrator approves: active, both people recorded.
	if !aliasList(t, s, reviewer).CanApprove {
		t.Fatal("an administrator is told they cannot approve")
	}
	if code, body := aliasCall(t, s, reviewer, http.MethodPost, "/api/ai/aliases/approve", dfwKey); code != http.StatusOK {
		t.Fatalf("approve: %d %s", code, body)
	}
	l = aliasList(t, s, a)
	if len(l.Pending) != 0 || len(l.Aliases) != 1 || l.Aliases[0].CreatedBy != a.Sub || l.Aliases[0].ApprovedBy != reviewer.Sub || l.Aliases[0].ApprovedAt == nil {
		t.Fatalf("after approve: %+v", l)
	}
	if !resolvesDFW(t, s, a) {
		t.Fatal("the approved name does not reach Iris")
	}
	// The same name again is already active: nothing to approve.
	if code, body := aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", dfwBody); code != http.StatusOK || !strings.Contains(body, `"state":"active"`) {
		t.Fatalf("re-propose of an active name: %d %s", code, body)
	}
	// Approving twice is a 404 (nothing is waiting any more).
	if code, _ := aliasCall(t, s, reviewer, http.MethodPost, "/api/ai/aliases/approve", dfwKey); code != http.StatusNotFound {
		t.Fatalf("second approve: %d", code)
	}
}

func TestDecliningATypedName(t *testing.T) {
	s, a, _ := aliasFixture(t)
	reviewer := aliasReviewer(a)
	op := jwtClaims{Sub: "u-op", Tenant: a.Tenant, Role: "operator"}

	// The proposer may withdraw their own.
	aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", dfwBody)
	if code, body := aliasCall(t, s, a, http.MethodPost, "/api/ai/aliases/decline", dfwKey); code != http.StatusNoContent {
		t.Fatalf("withdraw: %d %s", code, body)
	}
	// Someone else's: an administrator may decline, a non-administrator may not.
	aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", dfwBody)
	if code, _ := aliasCall(t, s, op, http.MethodPost, "/api/ai/aliases/decline", dfwKey); code != http.StatusForbidden {
		t.Fatalf("non-administrator decline: %d", code)
	}
	if len(aliasList(t, s, a).Pending) != 1 {
		t.Fatal("a refused decline removed the name")
	}
	if code, body := aliasCall(t, s, reviewer, http.MethodPost, "/api/ai/aliases/decline", dfwKey); code != http.StatusNoContent {
		t.Fatalf("administrator decline: %d %s", code, body)
	}
	if l := aliasList(t, s, a); len(l.Pending) != 0 || len(l.Aliases) != 0 {
		t.Fatalf("after decline: %+v", l)
	}
	if code, _ := aliasCall(t, s, reviewer, http.MethodPost, "/api/ai/aliases/decline", dfwKey); code != http.StatusNotFound {
		t.Fatalf("decline of nothing: %d", code)
	}
	for name, body := range map[string]string{"empty": `{}`, "smuggled tenant": `{"entity_type":"site","alias":"DFW","tenant_id":"t-b"}`, "junk": `nope`} {
		if code, _ := aliasCall(t, s, reviewer, http.MethodPost, "/api/ai/aliases/decline", body); code != http.StatusBadRequest {
			t.Errorf("%s body: %d, want 400", name, code)
		}
	}
	if code, _ := aliasCall(t, s, reviewer, http.MethodGet, "/api/ai/aliases/approve", ""); code != http.StatusMethodNotAllowed {
		t.Fatalf("GET approve: %d", code)
	}
	if code, _ := aliasCall(t, s, reviewer, http.MethodPost, "/api/ai/aliases/publish", dfwKey); code != http.StatusNotFound {
		t.Fatalf("unknown verb: %d", code)
	}
}

// A single-administrator workspace keeps its route: the platform owner,
// acting in the workspace through the tenant switcher, is the second person.
func TestPlatformOwnerCanBeTheSecondAdministrator(t *testing.T) {
	s, a, _ := aliasFixture(t)
	aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", dfwBody)
	owner := jwtClaims{Sub: "platform-owner", Role: "admin", Tenant: TenantGlobal, ActingTenant: a.Tenant}
	if code, body := aliasCall(t, s, owner, http.MethodPost, "/api/ai/aliases/approve", dfwKey); code != http.StatusOK {
		t.Fatalf("the platform owner acting in the workspace: %d %s", code, body)
	}
	if !resolvesDFW(t, s, a) {
		t.Fatal("the owner-approved name must reach Iris")
	}
	// From the Global view (no workspace chosen) it is refused.
	aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", `{"entity_type":"site","entity_id":"site:dfw-hq","alias":"Big D"}`)
	global := jwtClaims{Sub: "platform-owner", Role: "admin", Tenant: TenantGlobal}
	if code, _ := aliasCall(t, s, global, http.MethodPost, "/api/ai/aliases/approve", `{"entity_type":"site","alias":"Big D"}`); code != http.StatusBadRequest {
		t.Fatalf("Global-view approve: %d, want 400", code)
	}
}

// Names approved before the one-approval rule stay active and resolvable.
func TestExistingNamesStayActive(t *testing.T) {
	s, a, _ := aliasFixture(t)
	if err := s.nlqAliases.C.Upsert(entityalias.Alias{TenantID: a.Tenant, EntityType: "site", EntityID: "site:dfw-hq",
		Alias: "DFW", Norm: "dfw", Source: entityalias.SourceOperator, CreatedBy: a.Sub}); err != nil {
		t.Fatal(err)
	}
	if l := aliasList(t, s, a); len(l.Aliases) != 1 || len(l.Pending) != 0 {
		t.Fatalf("legacy name: %+v", l)
	}
	if !resolvesDFW(t, s, a) {
		t.Fatal("a name approved before the rule must keep working")
	}
}

// §3a: a pending name is invisible to, and unapprovable/undeclinable by,
// another tenant — every verb, an as_tenant walk, a smuggled tenant field.
func TestPendingNameIsTenantIsolated(t *testing.T) {
	s, a, b := aliasFixture(t)
	if code, body := aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", dfwBody); code != http.StatusAccepted {
		t.Fatalf("propose: %d %s", code, body)
	}
	if l := aliasList(t, s, b); len(l.Pending) != 0 || len(l.Aliases) != 0 {
		t.Fatalf("CROSS-TENANT LEAK: tenant B lists tenant A's pending name: %+v", l)
	}
	walker := b
	walker.ActingTenant = a.Tenant // a non-owner's as_tenant is never honoured
	for _, c := range []jwtClaims{b, aliasReviewer(b), walker} {
		for _, verb := range []string{"approve", "decline"} {
			if code, body := aliasCall(t, s, c, http.MethodPost, "/api/ai/aliases/"+verb, dfwKey); code != http.StatusNotFound {
				t.Errorf("tenant B (%s) %s of tenant A's pending name: %d %s, want 404", c.Sub, verb, code, body)
			}
		}
	}
	if code, _ := aliasCall(t, s, aliasReviewer(b), http.MethodPost, "/api/ai/aliases/approve",
		`{"entity_type":"site","alias":"DFW","tenant_id":"t-a"}`); code != http.StatusBadRequest {
		t.Fatalf("a smuggled tenant field: %d, want 400", code)
	}
	// Tenant B's own proposal of the same words is its own and does not
	// collide with A's.
	if code, body := aliasCall(t, s, b, http.MethodPut, "/api/ai/aliases", dfwBody); code != http.StatusAccepted {
		t.Fatalf("tenant B's own proposal: %d %s", code, body)
	}
	if code, body := aliasCall(t, s, aliasReviewer(b), http.MethodPost, "/api/ai/aliases/approve", dfwKey); code != http.StatusOK {
		t.Fatalf("tenant B approving its own: %d %s", code, body)
	}
	la := aliasList(t, s, a)
	if len(la.Pending) != 1 || len(la.Aliases) != 0 || la.Pending[0].CreatedBy != a.Sub {
		t.Fatalf("tenant A's pending name changed under tenant B's actions: %+v", la)
	}
	if resolvesDFW(t, s, a) {
		t.Fatal("tenant B's approval activated a name for tenant A")
	}
	if !resolvesDFW(t, s, b) {
		t.Fatal("tenant B's approved name does not resolve for B")
	}
}

// Without the pending store a typed name is refused, never written straight
// to the active names (fail closed).
func TestTypedNameWithoutAReviewStoreIsRefused(t *testing.T) {
	s, a, _ := aliasFixture(t)
	s.nlqAliases.Pending = nil
	if code, _ := aliasCall(t, s, a, http.MethodPut, "/api/ai/aliases", dfwBody); code != http.StatusServiceUnavailable {
		t.Fatalf("propose without a review store: %d, want 503", code)
	}
	if len(s.nlqAliases.List(a.Tenant, false)) != 0 {
		t.Fatal("a name was written without its second person")
	}
}
