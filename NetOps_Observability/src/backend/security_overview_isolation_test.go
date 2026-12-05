// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Route templates covered (the coverage guard matches this literal text):
//   "/api/security/overview"

package backend

// security_overview_isolation_test.go — CLAUDE.md §3a rule 5 for the SECURITY
// OVERVIEW (internal/secoverview), on the org_isolation_test.go template: two
// tenants, each with its own data in EVERY source the overview composes —
// advisory matches, a config drift row, hardening findings (through the fake
// OpenSearch the findings isolation test uses), notification episodes — read
// through the PRODUCTION wiring: s.routes() registers the overview with the
// real mux, and the overview reads each source back through that same mux
// under the caller's own claims.
//
// Asserted:
//   - own-only: a tenant operator's overview carries its own devices, drift,
//     findings and episodes, and no byte of the other tenant's;
//   - ?as_tenant into the other tenant is ignored for a non-owner;
//   - the platform owner's "All tenants" view is the sources' own cross view;
//   - the USERNAME GATE: an operator reads "a user" for an acknowledger, an
//     administrator of the tenant reads the name; another tenant's account is
//     never named, and a raw principal id is never returned;
//   - every source path the overview reads is a registered route, and the
//     vocabulary it mirrors still matches the owning packages.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/advmatch"
	"netops/backend/internal/advisory/advsync"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/hardening"
	"netops/backend/internal/licence"
	"netops/backend/internal/secnotify"
	"netops/backend/internal/secoverview"
	"netops/backend/internal/users"
	"netops/backend/internal/vuln"
	"netops/backend/models"
	"netops/backend/secapi"
)

// soNoDelivery is the notifier's sender in this test: the episodes are seeded
// directly, nothing is ever delivered.
type soNoDelivery struct{}

func (soNoDelivery) Fire(string, secnotify.Message)       {}
func (soNoDelivery) Resolve(string, secnotify.Message)    {}
func (soNoDelivery) Update(string, secnotify.Message)     {}
func (soNoDelivery) Notice(string, secnotify.Message) int { return 0 }

type soFixture struct {
	s      *server
	h      http.Handler
	annID  string // acme's acknowledger
	gusID  string // globex's acknowledger
	nowUTC time.Time
}

func soServer(t *testing.T) *soFixture {
	t.Helper()
	// Config backup + drift (acme-core drifted, globex-core seeded), built by
	// the production buildConfigBackup().
	fx := cfgSyncServer(t)
	s := fx.s
	dir := t.TempDir()

	// Versioned devices so the advisory matcher has something to match.
	s.discovery.Upsert(models.Device{ID: "acme-edge", Name: "acme-edge", Address: "10.1.0.9", Vendor: "cisco",
		OS: "Cisco IOS XE Software, Version 17.03.02", TenantID: "acme"})
	s.discovery.Upsert(models.Device{ID: "globex-edge", Name: "globex-edge", Address: "10.2.0.9", Vendor: "cisco",
		OS: "Cisco IOS XE Software, Version 17.03.02", TenantID: "globex"})

	// Advisories: the production buildAdvisoryExposure, one CRITICAL advisory
	// both tenants' edges run.
	s.vulns = vuln.NewFeed(filepath.Join(dir, "absent.csv"), nil, nil)
	t.Setenv(advsync.EnvCorpusDir, filepath.Join(dir, "corpus"))
	t.Setenv("ADVISORY_MATCHES_FILE", filepath.Join(dir, "matches.json"))
	t.Setenv(advsync.EnvFeatureFlag, "false")
	s.buildAdvisoryExposure()
	if s.advMatchAPI == nil {
		t.Fatal("advisory exposure did not build")
	}
	adv := corpus.Advisory{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-overview-crit", Title: "IOS XE Web UI Privilege Escalation",
		Severity: "critical", Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-20198", CVSS: 10,
			Platforms: []corpus.Platform{{Key: "iosxe", Vendor: "Cisco", Product: "IOS XE Software", Versions: []string{"17.3.2"}}}}}}
	if err := s.advSync.Store().Put(context.Background(), adv); err != nil {
		t.Fatal(err)
	}
	if _, err := s.advMatch.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Hardening findings: one failing critical control per tenant, each in its
	// own index family (the fake answers per index pattern, as OpenSearch does).
	fake := &secFakeOS{aggAware: true, docs: map[string]string{
		secPatternFor("acme"):   "[" + secDoc("acme-f1", "acme", "critical", "Fail", "ISP", "acme-edge") + "]",
		secPatternFor("globex"): "[" + secDoc("globex-f1", "globex", "critical", "Fail", "ISP", "globex-edge") + "]",
		"netops-secfindings-*": "[" + secDoc("acme-f1", "acme", "critical", "Fail", "ISP", "acme-edge") + "," +
			secDoc("globex-f1", "globex", "critical", "Fail", "ISP", "globex-edge") + "]",
	}}
	secStartFakeOS(t, fake)
	// Licence-neutral like the shared harness: the findings route is licence
	// gated at the mux, and this test is about tenancy, not the licence.
	s.entitlements = licence.NewUnlimitedService()
	s.secStore = secapi.NewFileStore("")
	s.secFindMetrics = secapi.NewMetrics()
	s.secAPI = secapi.New(s.securityAPIDeps())

	// Users: one acknowledger per tenant, so the username gate is testable.
	us, err := users.NewFileStore(filepath.Join(dir, "users.json"), userDeps())
	if err != nil {
		t.Fatal(err)
	}
	ann, err := us.CreateFull(users.User{Username: "ann", DisplayName: "Ann Acme", Role: RoleOperator, TenantID: "acme"}, "")
	if err != nil {
		t.Fatal(err)
	}
	gus, err := us.CreateFull(users.User{Username: "gus", DisplayName: "Gus Globex", Role: RoleOperator, TenantID: "globex"}, "")
	if err != nil {
		t.Fatal(err)
	}
	s.users = us

	// Notification episodes, seeded into each tenant's own store partition.
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	store := secnotify.NewMemStore()
	n, err := secnotify.New(secnotify.Deps{Store: store, Delivery: soNoDelivery{},
		Tenants: func() []string { return []string{"acme", "globex"} }, Redact: ai.RedactUsernames,
		Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	// The production gate and resolver (secNotifyAuthz sets CanSeeUsernames;
	// secNotifyActorName is the one acknowledger resolver the overview reuses).
	api, err := secnotify.NewAPI(secnotify.APIDeps{Notifier: n, Authz: s.secNotifyAuthz, ActorName: s.secNotifyActorName,
		WriteJSON: writeJSON, WriteError: writeError})
	if err != nil {
		t.Fatal(err)
	}
	s.secNotify, s.secNotifyAPI = n, api
	for _, ep := range []secnotify.Episode{
		{TenantID: "acme", ID: "ep-acme-telnet", Type: "telnet_enabled", Subject: "acme-edge", DeviceName: "acme-edge",
			Severity: "critical", Delivery: "immediate", Summary: "Telnet was enabled on acme-edge", State: "open",
			OpenedAt: now.Add(-time.Hour), LastSeenAt: now, Notified: "sent", AckedBy: ann.ID, AckedAt: now},
		{TenantID: "acme", ID: "ep-acme-open", Type: "aaa_removed", Subject: "acme-core", DeviceName: "acme-core",
			Severity: "critical", Delivery: "immediate", Summary: "AAA removed on acme-core", State: "open",
			OpenedAt: now.Add(-2 * time.Hour), LastSeenAt: now, Notified: "sent"},
		{TenantID: "globex", ID: "ep-globex-telnet", Type: "telnet_enabled", Subject: "globex-edge", DeviceName: "globex-edge",
			Severity: "critical", Delivery: "immediate", Summary: "Telnet was enabled on globex-edge", State: "open",
			OpenedAt: now.Add(-time.Hour), LastSeenAt: now, Notified: "sent", AckedBy: gus.ID, AckedAt: now},
	} {
		if err := store.Put(context.Background(), ep.TenantID, ep); err != nil {
			t.Fatal(err)
		}
	}

	mux := http.NewServeMux()
	s.routes(mux)
	return &soFixture{s: s, h: mux, annID: ann.ID, gusID: gus.ID, nowUTC: now}
}

func (fx *soFixture) get(t *testing.T, url string, c jwtClaims) (secoverview.Overview, string) {
	t.Helper()
	w := httptest.NewRecorder()
	fx.h.ServeHTTP(w, req(http.MethodGet, url, "", c))
	if w.Code != http.StatusOK {
		t.Fatalf("%s as %s/%s = %d (%s)", url, c.Tenant, c.Role, w.Code, w.Body.String())
	}
	var ov secoverview.Overview
	if err := json.Unmarshal(w.Body.Bytes(), &ov); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return ov, w.Body.String()
}

func soItem(ov secoverview.Overview, key string) secoverview.AttentionItem {
	for _, it := range ov.Attention {
		if it.Key == key {
			return it
		}
	}
	return secoverview.AttentionItem{}
}

func TestSecurityOverviewIsOwnTenantOnly(t *testing.T) {
	fx := soServer(t)
	for _, tc := range []struct {
		own, other string
		claims     jwtClaims
	}{
		{"acme", "globex", acme()},
		{"globex", "acme", globex()},
	} {
		ov, body := fx.get(t, secoverview.PathOverview, tc.claims)
		// Non-vacuous: every source answered with the caller's OWN data.
		if !ov.Advisories.OK() || !ov.Configuration.Drift.OK() || !ov.Configuration.Hardening.OK() || !ov.Notifications.OK() {
			t.Fatalf("%s: every source must answer — the guard would be vacuous: %s", tc.own, body)
		}
		if ov.Advisories.Devices != 2 || ov.Advisories.AffectedDevices != 1 || len(ov.Advisories.Top) != 1 {
			t.Fatalf("%s advisories = %+v", tc.own, ov.Advisories)
		}
		if it := soItem(ov, secoverview.KeyCriticalAdvisories); it.Count == nil || *it.Count != 1 || *it.Devices != 1 {
			t.Fatalf("%s critical advisories = %+v", tc.own, it)
		}
		if h := ov.Configuration.Hardening; h.FailingControls != 1 || h.DevicesAffected != 1 || h.CriticalControls != 1 {
			t.Fatalf("%s hardening = %+v", tc.own, h)
		}
		if d := ov.Configuration.Drift; d.Drifted+d.InSync+d.NoBaseline+d.Unknown != 1 {
			t.Fatalf("%s drift must count its one device only: %+v", tc.own, d)
		}
		for _, n := range ov.Notifications.Items {
			if !strings.HasPrefix(n.ID, "ep-"+tc.own+"-") {
				t.Fatalf("TENANT LEAK: %s's overview listed episode %s", tc.own, n.ID)
			}
		}
		if len(ov.Notifications.Items) == 0 {
			t.Fatalf("%s: own episodes missing", tc.own)
		}
		if strings.Contains(body, tc.other) {
			t.Fatalf("TENANT LEAK: %s's overview carried %s data: %s", tc.own, tc.other, body)
		}
	}
	// acme has one unacknowledged open critical episode; the acknowledged one
	// does not count.
	ov, _ := fx.get(t, secoverview.PathOverview, acme())
	if it := soItem(ov, secoverview.KeyCriticalNotifications); it.Count == nil || *it.Count != 1 {
		t.Fatalf("acme unacknowledged critical = %+v", it)
	}
	if d := ov.Configuration.Drift; d.Drifted != 1 || soItem(ov, secoverview.KeyDrifted).Count == nil || *soItem(ov, secoverview.KeyDrifted).Count != 1 {
		t.Fatalf("acme's drifted device = %+v", d)
	}
}

func TestSecurityOverviewIgnoresAsTenantForANonOwner(t *testing.T) {
	fx := soServer(t)
	for _, url := range []string{secoverview.PathOverview + "?as_tenant=globex", secoverview.PathOverview + "?as_tenant=all"} {
		_, body := fx.get(t, url, acme())
		if strings.Contains(body, "globex") {
			t.Fatalf("%s: as_tenant into another tenant must be ignored: %s", url, body)
		}
		if !strings.Contains(body, "ep-acme-") {
			t.Fatalf("%s: acme's own data missing", url)
		}
	}
}

func TestSecurityOverviewPlatformOwnerSeesTheSourcesCrossView(t *testing.T) {
	fx := soServer(t)
	ov, body := fx.get(t, secoverview.PathOverview, platformOwner())
	if !strings.Contains(body, "ep-acme-telnet") || !strings.Contains(body, "ep-globex-telnet") {
		t.Fatalf("the owner's All tenants view is each source's cross view: %s", body)
	}
	if ov.Advisories.Devices < 4 {
		t.Fatalf("owner advisory devices = %d, want every tenant's", ov.Advisories.Devices)
	}
}

func TestSecurityOverviewUsernameGate(t *testing.T) {
	fx := soServer(t)
	// An operator is behind the gate: "a user", and no name or id anywhere.
	ov, body := fx.get(t, secoverview.PathOverview, acme())
	var acked *secoverview.NotificationRow
	for i := range ov.Notifications.Items {
		if ov.Notifications.Items[i].ID == "ep-acme-telnet" {
			acked = &ov.Notifications.Items[i]
		}
	}
	if acked == nil || acked.AckedBy != secoverview.MaskedActor || acked.AckedAt == nil {
		t.Fatalf("operator acknowledgement = %+v", acked)
	}
	for _, leak := range []string{"Ann Acme", fx.annID, `"ann"`} {
		if strings.Contains(body, leak) {
			t.Fatalf("USERNAME LEAK: an operator read %q: %s", leak, body)
		}
	}
	// The tenant's administrator may see who acknowledged.
	ov, _ = fx.get(t, secoverview.PathOverview, tAdmin("acme"))
	for _, n := range ov.Notifications.Items {
		if n.ID == "ep-acme-telnet" && n.AckedBy != "Ann Acme" {
			t.Fatalf("admin acknowledgement = %q, want the name", n.AckedBy)
		}
	}
	// Another tenant's account is never named, even to an administrator, and a
	// raw principal id is never the answer.
	r := req(http.MethodGet, secoverview.PathOverview, "", tAdmin("acme"))
	if got := fx.s.secNotifyActorName(r, fx.gusID); got != "" {
		t.Fatalf("acme's admin resolved globex's acknowledger: %q", got)
	}
	if got := fx.s.secNotifyActorName(r, "no-such-user"); got != "" {
		t.Fatalf("an unknown id resolved to %q", got)
	}
}

func TestSecurityOverviewNeedsInfrastructureRead(t *testing.T) {
	fx := soServer(t)
	w := httptest.NewRecorder()
	fx.h.ServeHTTP(w, req(http.MethodGet, secoverview.PathOverview, "", jwtClaims{Sub: "nobody", Role: "no-such-role", Tenant: "acme"}))
	if w.Code != http.StatusForbidden {
		t.Fatalf("a role without infrastructure:read = %d, want 403", w.Code)
	}
	w = httptest.NewRecorder()
	fx.h.ServeHTTP(w, req(http.MethodPost, secoverview.PathOverview, "", acme()))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", w.Code)
	}
}

// Every route the overview reads is registered in main.go — a renamed source
// would otherwise turn a whole section "not enabled" without failing anything.
func TestSecurityOverviewSourcesAreRegisteredRoutes(t *testing.T) {
	live := map[string]bool{}
	for _, r := range registeredAPIRoutes(t) {
		live[r] = true
	}
	if !live[secoverview.PathOverview] {
		t.Fatalf("%s is not registered", secoverview.PathOverview)
	}
	for _, p := range secoverview.SourcePaths() {
		if !live[p] {
			t.Errorf("the overview reads %s, which main.go does not register", p)
		}
	}
}

// The vocabulary secoverview mirrors (it may not import these domains) still
// matches the owning packages.
func TestSecurityOverviewVocabularyMatchesItsSources(t *testing.T) {
	for _, c := range [][2]string{
		{secoverview.StateExposed, advmatch.StateAffectedExposed},
		{secoverview.StateNotConfigured, advmatch.StateAffectedFeatureNotConfigured},
		{secoverview.StateNotChecked, advmatch.StateAffectedExposureNotChecked},
		{secoverview.AssessUnassessed, advmatch.VerdictUnassessed},
		{secoverview.ReasonNoVersion, advmatch.ReasonVersionUnknown},
		{secoverview.RuleNoRulesForPlatform, hardening.RuleNoRulesForPlatform},
		{secoverview.RulePlatformUnresolved, hardening.RulePlatformUnresolved},
		{secoverview.RuleDialectNotLicensed, hardening.RuleDialectNotLicensed},
		{secoverview.DeliveredSent, secnotify.NoteSent},
		{secoverview.DeliveredDigest, secnotify.NoteDigest},
		{secoverview.DeliveredDigested, secnotify.NoteDigested},
		{secoverview.DeliveredShown, secnotify.NoteShown},
		{secoverview.DeliveredHeld, secnotify.NoteHeld},
		{secoverview.DeliveredPending, secnotify.NotePending},
		{secoverview.DeliveredFlapping, secnotify.NoteFlapping},
		{secoverview.DeliveredDropped, secnotify.NoteDropped},
	} {
		if c[0] != c[1] {
			t.Errorf("secoverview mirrors %q but the source says %q", c[0], c[1])
		}
	}
}
