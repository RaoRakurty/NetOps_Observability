// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// advisory_matches_isolation_test.go — the CLAUDE.md §3a rule-5 cross-org test
// for Advisories & Exposures (A2+A3), through the REAL wiring:
// buildAdvisoryExposure() builds the sync, the corpus assessor, the match
// register and both APIs, so the gates under test are the production
// s.advisoryAuthz / requirePlatformAdmin mappings and the production
// device-owner resolution. Modelled on config_sync_isolation_test.go.
//
// Proven here:
//   - GET /api/advisories lists the caller's OWN devices' matches only, in
//     both views, and the register rows were written under each device's own
//     tenant;
//   - GET /api/advisories/device for a FOREIGN device id is 404 (absent and
//     foreign are indistinguishable), also with ?as_tenant into the other org;
//   - GET /api/advisories/detail lists only the caller's devices for an
//     advisory both tenants are exposed to;
//   - the platform-global sync status is the platform owner's only: a tenant
//     admin holding administration:admin gets 403;
//   - a device with no version is unassessed (never not_affected);
//   - PSIRT A4: the exposure checker is built by the real wiring; an affected
//     row with no curated predicate is "not checked" (never "not
//     configured"); one tenant's exposure EVIDENCE never reaches another
//     tenant's list, device or detail view; the show-command gateway refuses a
//     device outside the asking tenant, and with config backup off there is
//     no configuration to read (absent, not an error).

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"netops/backend/internal/advisory"
	"netops/backend/internal/advisory/advmatch"
	"netops/backend/internal/advisory/advsync"
	"netops/backend/internal/advisory/exposure"
	"netops/backend/internal/advisory/corpus"
	"netops/backend/internal/discovery"
	"netops/backend/internal/vuln"
	"netops/backend/models"
)

func advServer(t *testing.T) *server {
	t.Helper()
	dir := t.TempDir()
	roles, err := newRoleStore(filepath.Join(dir, "roles.json"))
	if err != nil {
		t.Fatal(err)
	}
	d := discovery.NewDiscoveryAggregator()
	d.Upsert(models.Device{ID: "acme-edge", Name: "acme-edge", Address: "10.1.0.1", Vendor: "cisco",
		OS: "Cisco IOS XE Software, Version 17.03.02", TenantID: "acme"})
	d.Upsert(models.Device{ID: "globex-edge", Name: "globex-edge", Address: "10.2.0.1", Vendor: "cisco",
		OS: "Cisco IOS XE Software, Version 17.03.02", TenantID: "globex"})
	d.Upsert(models.Device{ID: "acme-noversion", Name: "acme-noversion", Address: "10.1.0.2", Vendor: "cisco",
		OS: "Viptela SNMP agent", TenantID: "acme"})
	s := &server{roles: roles, discovery: d, vulns: vuln.NewFeed(filepath.Join(dir, "absent.csv"), nil, nil)}
	t.Setenv(advsync.EnvCorpusDir, filepath.Join(dir, "corpus"))
	t.Setenv("ADVISORY_MATCHES_FILE", filepath.Join(dir, "matches.json"))
	t.Setenv(advsync.EnvFeatureFlag, "false") // no network in a test
	s.buildAdvisoryExposure()
	if s.advMatchAPI == nil || s.advSyncAPI == nil {
		t.Fatal("advisory exposure did not build")
	}
	// One advisory that hits IOS-XE 17.3.2 — both tenants run it.
	adv := corpus.Advisory{Source: advisory.SourceCiscoCSAF, ID: "cisco-sa-test-tls-dos", Title: "IOS XE TLS DoS",
		Severity: "high", Vulnerabilities: []corpus.Vulnerability{{CVE: "CVE-2026-20004", CVSS: 8.6,
			Platforms: []corpus.Platform{{Key: "iosxe", Vendor: "Cisco", Product: "IOS XE Software", Versions: []string{"17.3.2"}}}}}}
	if err := s.advSync.Store().Put(context.Background(), adv); err != nil {
		t.Fatal(err)
	}
	if _, err := s.advMatch.Pass(context.Background()); err != nil {
		t.Fatal(err)
	}
	return s
}

func advDo(h http.HandlerFunc, url string, claims jwtClaims) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h(w, req(http.MethodGet, url, "", claims))
	return w
}

func TestAdvisoryMatchesAreOwnTenantOnly(t *testing.T) {
	s := advServer(t)
	w := advDo(s.handleAdvisories, "/api/advisories", acme())
	if w.Code != http.StatusOK {
		t.Fatalf("acme list = %d (%s)", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "acme-edge") || !strings.Contains(w.Body.String(), "cisco-sa-test-tls-dos") {
		t.Fatalf("acme's own match is missing — the guard would be vacuous: %s", w.Body.String())
	}
	if strings.Contains(w.Body.String(), "globex") {
		t.Fatalf("TENANT LEAK: acme's list carried globex data: %s", w.Body.String())
	}
	w = advDo(s.handleAdvisories, "/api/advisories?view=device", globex())
	if !strings.Contains(w.Body.String(), "globex-edge") || strings.Contains(w.Body.String(), "acme") {
		t.Fatalf("globex device view: %s", w.Body.String())
	}
	// The rows were written under each DEVICE's tenant.
	for _, ten := range []string{"acme", "globex"} {
		rows, err := s.advMatchDB.TenantRows(context.Background(), ten)
		if err != nil || len(rows) != 1 || rows[0].TenantID != ten {
			t.Fatalf("%s rows: %+v %v", ten, rows, err)
		}
	}
	// A device with no version is UNASSESSED with its reason, never not_affected.
	w = advDo(s.handleAdvisoryDevice, "/api/advisories/device?id=acme-noversion", acme())
	var dev struct {
		Assessment string `json:"assessment"`
		Reason     string `json:"reason"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &dev); err != nil || dev.Assessment != "unassessed" || dev.Reason != corpus.ReasonNoVersion {
		t.Fatalf("no-version device: %s (%v)", w.Body.String(), err)
	}
}

func TestAdvisoryForeignDeviceIs404(t *testing.T) {
	s := advServer(t)
	if w := advDo(s.handleAdvisoryDevice, "/api/advisories/device?id=acme-edge", acme()); w.Code != http.StatusOK {
		t.Fatalf("own device = %d", w.Code)
	}
	for _, u := range []string{
		"/api/advisories/device?id=globex-edge",
		"/api/advisories/device?id=globex-edge&as_tenant=globex",
		"/api/advisories/device?id=does-not-exist",
	} {
		if w := advDo(s.handleAdvisoryDevice, u, acme()); w.Code != http.StatusNotFound {
			t.Fatalf("%s = %d, want 404", u, w.Code)
		}
	}
	w := advDo(s.handleAdvisoryDetail, "/api/advisories/detail?source=cisco-csaf&id=cisco-sa-test-tls-dos&as_tenant=globex", acme())
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "acme-edge") || strings.Contains(w.Body.String(), "globex-edge") {
		t.Fatalf("detail must list only the caller's devices: %d %s", w.Code, w.Body.String())
	}
	if w := advDo(s.handleAdvisories, "/api/advisories?as_tenant=globex", acme()); strings.Contains(w.Body.String(), "globex-edge") {
		t.Fatalf("as_tenant into another org must be ignored: %s", w.Body.String())
	}
}

func TestAdvisorySourcesArePlatformOwnerOnly(t *testing.T) {
	s := advServer(t)
	for name, c := range map[string]jwtClaims{"operator": acme(), "tenant admin": tAdmin("acme")} {
		if w := advDo(s.handleAdvisorySources, "/api/platform/advisory-sources", c); w.Code != http.StatusForbidden {
			t.Fatalf("%s = %d, want 403 (platform-global plumbing)", name, w.Code)
		}
	}
	w := advDo(s.handleAdvisorySources, "/api/platform/advisory-sources", platformOwner())
	if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "cisco-csaf") {
		t.Fatalf("owner = %d %s", w.Code, w.Body.String())
	}
}

func TestAdvisoryExposureEvidenceIsOwnTenantOnly(t *testing.T) {
	s := advServer(t)
	if s.advExposure == nil {
		t.Fatal("the A4 exposure checker was not built by the real wiring")
	}
	ctx := context.Background()
	// No curated predicate for the test advisory → not checked, with the reason.
	rows, err := s.advMatchDB.TenantRows(ctx, "acme")
	if err != nil || len(rows) != 1 || rows[0].State != advmatch.StateAffectedExposureNotChecked || rows[0].Reason != advmatch.ReasonNoPredicate {
		t.Fatalf("acme row without a predicate: %+v %v", rows, err)
	}
	// Each tenant's row carries its own (redacted) evidence.
	for _, tc := range []struct{ tenant, dev, line string }{
		{"acme", "acme-edge", "ACME-EVIDENCE ip http secure-server"},
		{"globex", "globex-edge", "GLOBEX-EVIDENCE ip http server"},
	} {
		rs, _ := s.advMatchDB.TenantRows(ctx, tc.tenant)
		m := rs[0]
		m.State = advmatch.StateAffectedExposed
		m.Exposure = advmatch.Exposure{Method: advmatch.MethodConfig, PredicateID: "p", PredicateVersion: 1,
			Evidence: []advmatch.EvidenceLine{{Line: 7, Text: tc.line}}}
		if err := s.advMatchDB.Apply(ctx, tc.tenant, []advmatch.Match{m}); err != nil {
			t.Fatal(err)
		}
	}
	for _, u := range []string{
		"/api/advisories", "/api/advisories?view=device", "/api/advisories?as_tenant=globex",
		"/api/advisories/device?id=acme-edge", "/api/advisories/detail?source=cisco-csaf&id=cisco-sa-test-tls-dos&as_tenant=globex",
	} {
		h := s.handleAdvisories
		switch {
		case strings.HasPrefix(u, "/api/advisories/device"):
			h = s.handleAdvisoryDevice
		case strings.HasPrefix(u, "/api/advisories/detail"):
			h = s.handleAdvisoryDetail
		}
		w := advDo(h, u, acme())
		if w.Code != http.StatusOK {
			t.Fatalf("%s = %d", u, w.Code)
		}
		if strings.Contains(w.Body.String(), "GLOBEX-EVIDENCE") {
			t.Fatalf("TENANT LEAK: %s carried globex's exposure evidence: %s", u, w.Body.String())
		}
	}
	if w := advDo(s.handleAdvisories, "/api/advisories", acme()); !strings.Contains(w.Body.String(), "ACME-EVIDENCE") {
		t.Fatalf("acme's own evidence is missing — the guard would be vacuous: %s", w.Body.String())
	}
	// The show-command gateway resolves a device ONLY inside the asking tenant.
	if _, err := s.advisoryShowFamily(ctx, "acme", "globex-edge"); !errors.Is(err, exposure.ErrShowRefused) {
		t.Fatalf("acme resolved globex's device for a show command: %v", err)
	}
	if fam, err := s.advisoryShowFamily(ctx, "acme", "acme-edge"); err != nil || fam != "cisco" {
		t.Fatalf("own device family = %q %v", fam, err)
	}
	if _, err := s.advisoryShowRun(ctx, "globex", "acme-edge", "show version", false, 1024); !errors.Is(err, exposure.ErrShowRefused) {
		t.Fatalf("globex ran a command on acme's device: %v", err)
	}
	// Config backup off: nothing to read — absent, never an error.
	if _, ok, err := s.advisoryLatestConfig(ctx, "acme", "acme-edge"); ok || err != nil {
		t.Fatalf("config backup off: ok=%v err=%v", ok, err)
	}
}
