// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// config_sync_isolation_test.go — the CLAUDE.md §3a rule-5 cross-org test for
// configuration SYNC independent of backup (owner requirement 2026-12-02),
// exercised through the REAL wiring: buildConfigBackup() builds the module, so
// the gates under test are the production s.configAuthz / s.configDriftAuthz /
// s.configSyncSettingsAuthz mappings and the production device-owner
// resolution — not a fake. Modelled on config_backup_isolation_test.go.
//
// Proven here:
//   - GET …/config/status carries the sync fields for the caller's OWN device
//     only, and never another tenant's verdict or observed fingerprint;
//   - a FOREIGN device id answers 404 on POST …/config/sync and on
//     GET …/config/sync/diff — absent and foreign are indistinguishable;
//   - ?as_tenant into another org is IGNORED for a tenant user on both routes
//     (still 404), and a tenant_id in the Sync-now body is never read: the owner
//     is the device row's tenant;
//   - the drift diff renders for the owner, REDACTED, and the sealed observed
//     copy fails to open under another tenant's key;
//   - the cadence is readable by a tenant user and writable by the platform
//     owner only — a tenant admin holding administration:admin gets 403.

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/configdrift"
	"netops/backend/internal/configstore"
	"netops/backend/models"
)

const (
	// The configuration acme's device is drifted TO: its golden (seeded by
	// cfgServer) plus one changed line and a secret the diff must redact.
	cfgAcmeObserved = "hostname acme-core\nsnmp-server community ACMEDRIFTSECRET ro\nlogging host 10.9.9.9\n"
)

// cfgSyncServer is cfgServer plus a DRIFTED acme device: its state row carries
// the observed fingerprint, and the sealed observed copy sits in the observed
// store — exactly what a drifted sync check leaves behind.
func cfgSyncServer(t *testing.T) *cfgFixture {
	t.Helper()
	return cfgServerWith(t, func(fx *cfgFixture, sealer configSealer) {
		obs, err := configstore.NewObservedStore(fx.blobs, sealer)
		if err != nil {
			t.Fatalf("observed store: %v", err)
		}
		if err := obs.Put("acme", "acme-core", cfgAcmeObserved); err != nil {
			t.Fatalf("observed put: %v", err)
		}
		at := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
		ds := configdrift.NewFileStore(fx.states)
		if err := ds.Put(context.Background(), "acme", false, configdrift.State{
			TenantID: "acme", DeviceID: "acme-core", State: configdrift.StateDrifted,
			LastSHA: cfgAcmeSHA, GoldenSHA: cfgAcmeSHA, Added: 2, Removed: 1,
			LastCheckedAt: at, CheckedBy: "scheduled", CheckMethod: configdrift.MethodCheck,
			DriftSince: at, ObservedSHA: configstore.SHA256Hex(cfgAcmeObserved), ObservedAt: at,
			UpdatedAt: at,
		}); err != nil {
			t.Fatalf("state put: %v", err)
		}
	})
}

func TestConfigSyncStatusIsOwnTenantOnly(t *testing.T) {
	fx := cfgSyncServer(t)
	w, _ := cfgDo(fx.s, http.MethodGet, "/api/devices/acme-core/config/status", acme())
	if w.Code != http.StatusOK {
		t.Fatalf("own status = %d (%s)", w.Code, w.Body.String())
	}
	var st map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &st); err != nil {
		t.Fatal(err)
	}
	if st["state"] != configdrift.StateDrifted || st["diff_available"] != true ||
		st["check_method"] != configdrift.MethodCheck || st["drift_since"] == nil || st["last_checked_at"] == nil {
		t.Fatalf("own status must carry the sync fields — the guard would be vacuous: %v", st)
	}
	// globex reads its own device and never acme's verdict.
	w, _ = cfgDo(fx.s, http.MethodGet, "/api/devices/globex-core/config/status", globex())
	if w.Code != http.StatusOK {
		t.Fatalf("globex own status = %d", w.Code)
	}
	if strings.Contains(w.Body.String(), configdrift.StateDrifted) ||
		strings.Contains(w.Body.String(), configstore.SHA256Hex(cfgAcmeObserved)) {
		t.Fatalf("TENANT LEAK: globex's status carried acme's sync verdict: %s", w.Body.String())
	}
	// The bulk list: own-only, and the drift fields ride only on own rows.
	ids := cfgDriftIDs(t, fx.s, "/api/config/drift", globex())
	if len(ids) != 1 || ids[0] != "globex-core" {
		t.Fatalf("globex's drift list = %v", ids)
	}
}

func TestConfigSyncForeignDeviceIsAlways404(t *testing.T) {
	fx := cfgSyncServer(t)
	for _, tc := range []struct {
		method, path, body string
	}{
		{http.MethodPost, "/api/devices/acme-core/config/sync", ""},
		{http.MethodPost, "/api/devices/acme-core/config/sync?as_tenant=acme", ""},
		{http.MethodPost, "/api/devices/acme-core/config/sync", `{"tenant_id":"acme"}`},
		{http.MethodGet, "/api/devices/acme-core/config/sync/diff", ""},
		{http.MethodGet, "/api/devices/acme-core/config/sync/diff?as_tenant=acme", ""},
		{http.MethodPost, "/api/devices/no-such-device/config/sync", ""},
		{http.MethodGet, "/api/devices/no-such-device/config/sync/diff", ""},
	} {
		w := httptest.NewRecorder()
		claimed := fx.s.configAPI.ServeDeviceSubroute(w, req(tc.method, tc.path, tc.body, globex()))
		if !claimed {
			t.Fatalf("%s %s was not claimed by the subtree", tc.method, tc.path)
		}
		if w.Code != http.StatusNotFound {
			t.Errorf("globex %s %s = %d, want 404 (%s)", tc.method, tc.path, w.Code, w.Body.String())
		}
		for _, leak := range []string{"ACMEDRIFTSECRET", "logging host", configstore.SHA256Hex(cfgAcmeObserved)} {
			if strings.Contains(w.Body.String(), leak) {
				t.Errorf("TENANT LEAK: %s %s carried %q: %s", tc.method, tc.path, leak, w.Body.String())
			}
		}
	}
}

func TestConfigSyncDiffIsOwnerOnlyAndRedacted(t *testing.T) {
	fx := cfgSyncServer(t)
	w, _ := cfgDo(fx.s, http.MethodGet, "/api/devices/acme-core/config/sync/diff", acme())
	if w.Code != http.StatusOK {
		t.Fatalf("own sync diff = %d (%s)", w.Code, w.Body.String())
	}
	var d map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &d); err != nil {
		t.Fatal(err)
	}
	unified, _ := d["unified"].(string)
	if !strings.Contains(unified, "logging host") {
		t.Fatalf("the diff must show what drifted — the guard would be vacuous: %v", d)
	}
	if strings.Contains(w.Body.String(), "ACMEDRIFTSECRET") || strings.Contains(w.Body.String(), "ACMESECRET") {
		t.Fatalf("the sync diff must be rendered REDACTED: %s", w.Body.String())
	}
	if d["to"] != configstore.SHA256Hex(cfgAcmeObserved) {
		t.Fatalf("diff target = %v", d["to"])
	}
	// globex's own device is not drifted: nothing to show, and never acme's.
	w, _ = cfgDo(fx.s, http.MethodGet, "/api/devices/globex-core/config/sync/diff", globex())
	if w.Code != http.StatusNotFound || strings.Contains(w.Body.String(), "logging host") {
		t.Fatalf("globex own diff = %d (%s)", w.Code, w.Body.String())
	}

	// The sealed observed copy is bound to its tenant: opened with globex's key
	// it does not yield acme's configuration.
	obs, err := configstore.NewObservedStore(fx.blobs, configSealer{v: fx.s.vault})
	if err != nil {
		t.Fatal(err)
	}
	if got, err := obs.Get("acme", "acme-core"); err != nil || got != cfgAcmeObserved {
		t.Fatalf("owner open = %v (the guard would be vacuous)", err)
	}
	if got, err := obs.Get("globex", "acme-core"); err == nil && strings.Contains(got, "ACMEDRIFTSECRET") {
		t.Fatal("TENANT LEAK: acme's observed configuration opened under globex")
	}
}

func TestConfigSyncNowIgnoresBodyTenantAndAsTenant(t *testing.T) {
	fx := cfgSyncServer(t)
	// acme's OWN device is accepted past the device gate: with no backup login
	// set it is refused at the click (409, nothing dialled) — never a 404, and
	// the body tenant changes nothing about the answer.
	for _, tc := range []struct{ path, body string }{
		{"/api/devices/acme-core/config/sync", ""},
		{"/api/devices/acme-core/config/sync", `{"tenant_id":"globex"}`},
		{"/api/devices/acme-core/config/sync?as_tenant=globex", ""},
	} {
		w := httptest.NewRecorder()
		fx.s.configAPI.ServeDeviceSubroute(w, req(http.MethodPost, tc.path, tc.body, acme()))
		if w.Code != http.StatusConflict || !strings.Contains(w.Body.String(), configstore.CodeBackupLoginMissing) {
			t.Fatalf("acme POST %s %s = %d (%s), want 409 backup_login_missing", tc.path, tc.body, w.Code, w.Body.String())
		}
	}
	// ?as_tenant cannot carry acme onto globex's device.
	w := httptest.NewRecorder()
	fx.s.configAPI.ServeDeviceSubroute(w, req(http.MethodPost, "/api/devices/globex-core/config/sync?as_tenant=globex", "", acme()))
	if w.Code != http.StatusNotFound {
		t.Fatalf("acme ?as_tenant=globex on globex's device = %d, want 404", w.Code)
	}
}

func TestConfigSyncSettingsWriteIsPlatformOwnerOnly(t *testing.T) {
	fx := cfgSyncServer(t)
	do := func(method, body string, claims jwtClaims) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		fx.s.configSyncSettingsAPI.ServeHTTP(w, req(method, "/api/config/sync-settings", body, claims))
		return w
	}
	if w := do(http.MethodGet, "", acme()); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"can_edit":false`) {
		t.Fatalf("tenant read = %d (%s)", w.Code, w.Body.String())
	}
	for name, claims := range map[string]jwtClaims{"operator": acme(), "tenant admin": tAdmin("acme")} {
		if w := do(http.MethodPut, `{"cadence_minutes":5}`, claims); w.Code != http.StatusForbidden {
			t.Fatalf("%s PUT = %d, want 403 (%s)", name, w.Code, w.Body.String())
		}
	}
	if w := do(http.MethodPut, `{"cadence_minutes":15}`, platformOwner()); w.Code != http.StatusOK ||
		!strings.Contains(w.Body.String(), `"cadence_minutes":15`) {
		t.Fatalf("platform owner PUT = %d (%s)", w.Code, w.Body.String())
	}
	// A tenant field in the body is refused, never honoured.
	if w := do(http.MethodPut, `{"cadence_minutes":15,"tenant_id":"acme"}`, platformOwner()); w.Code != http.StatusBadRequest {
		t.Fatalf("body tenant_id = %d, want 400", w.Code)
	}
}

func TestConfigSyncFlagOffRegistersNothing(t *testing.T) {
	s := &server{}
	if s.configSync != nil || s.configSyncSettingsAPI != nil {
		t.Fatal("a flag-off server must construct nothing")
	}
	w := httptest.NewRecorder()
	if s.configAPI.ServeDeviceSubroute(w, req(http.MethodPost, "/api/devices/acme-core/config/sync", "", acme())) {
		t.Fatal("a nil configAPI claimed the sync route")
	}
}

// Sync PR 2 through the REAL wiring: the bridge's OnDeviceChange is
// configChangeHint over the production scheduler and the production
// tenant-filtered device list. A change row canonicalises to one of the row's
// OWN tenant's devices (a hostname shared across tenants never crosses), a row
// naming another tenant's device id is counted unknown_device and dropped, and
// two spellings of one device coalesce into one hint.
func TestConfigChangeHintIsTenantBound(t *testing.T) {
	fx := cfgServer(t)
	for _, d := range []models.Device{
		{ID: "acme-edge-7", Name: "EDGE-7", Address: "10.1.0.7", Vendor: "cisco", OS: "IOS-XE", TenantID: "acme", Monitored: true},
		{ID: "globex-edge-7", Name: "EDGE-7", Address: "10.2.0.7", Vendor: "cisco", OS: "IOS-XE", TenantID: "globex", Monitored: true},
	} {
		fx.s.discovery.Upsert(d)
	}
	hook := fx.s.configChangeHint()
	if hook == nil {
		t.Fatal("sync is built but the bridge gets no change hook")
	}
	now := time.Now().UTC()
	hook("globex", "acme-edge-7", "syslog", now) // acme's device id on a globex row
	hook("acme", "EDGE-7", "syslog", now)        // acme's own EDGE-7, by hostname
	hook("acme", "acme-edge-7", "syslog", now)   // the same device by id: coalesced
	hook("globex", "EDGE-7", "syslog", now)      // globex's own EDGE-7
	snap := fx.s.configSync.Metrics().Snapshot()
	if snap["hints:syslog:unknown_device"] != 1 || snap["hints:syslog:accepted"] != 2 || snap["hints:syslog:coalesced"] != 1 {
		t.Fatalf("hint counters = %v", snap)
	}
}
