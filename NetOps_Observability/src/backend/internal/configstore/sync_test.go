// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// sync_test.go — what the config module gives the read-only sync check
// (internal/configdrift): ReadRunning, the shared per-device claim, the sealed
// observed copy, and the two routes it owns under the device subtree.

func TestReadRunningStoresNothing(t *testing.T) {
	f := newFixture(t, nil)
	dev := f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.gw.set("d1", sampleConfig("edge-01"))

	text, vendor, err := f.mgr.ReadRunning(context.Background(), dev)
	if err != nil {
		t.Fatal(err)
	}
	if vendor != VendorCisco || !strings.Contains(text, "hostname edge-01") {
		t.Fatalf("ReadRunning = %q / %q", vendor, text)
	}
	if strings.Contains(text, "Last configuration change") {
		t.Fatal("ReadRunning must return the NORMALIZED configuration")
	}
	rows, _ := f.store.List(context.Background(), "acme", false, "d1")
	if len(rows) != 0 {
		t.Fatalf("ReadRunning stored %d version row(s)", len(rows))
	}
	if entries, _ := os.ReadDir(f.root); len(entries) != 0 {
		t.Fatalf("ReadRunning wrote %d blob entr(ies)", len(entries))
	}
	if len(f.captured) != 0 || len(f.failures) != 0 || len(f.auditActions()) != 0 {
		t.Fatal("ReadRunning must not notify the drift consumer or audit")
	}
}

func TestReadRunningRefusalsMatchTheBackup(t *testing.T) {
	f := newFixture(t, nil)
	dev := f.addDevice("d1", "acme", "Arista EOS")
	f.gw.set("d1", "% Invalid input (privileged mode required)\n")
	if _, _, err := f.mgr.ReadRunning(context.Background(), dev); !errors.Is(err, ErrCLIRefused) {
		t.Fatalf("CLI refusal = %v, want ErrCLIRefused", err)
	}
	f.gw.set("d1", "   \n\n")
	if _, _, err := f.mgr.ReadRunning(context.Background(), dev); !errors.Is(err, ErrEmptyConfig) {
		t.Fatalf("empty = %v, want ErrEmptyConfig", err)
	}
	unknown := f.addDevice("d2", "acme", "Mystery OS")
	if _, _, err := f.mgr.ReadRunning(context.Background(), unknown); !errors.Is(err, ErrNoVendor) {
		t.Fatalf("no vendor = %v, want ErrNoVendor", err)
	}
	if rows, _ := f.store.List(context.Background(), "acme", false, "d1"); len(rows) != 0 {
		t.Fatal("a refused read must not be filed as a failed capture row by ReadRunning")
	}
}

// TestCheckAndBackupShareOneClaim: a sync check and a backup never dial one
// device at the same time, and the status endpoint tells them apart.
func TestCheckAndBackupShareOneClaim(t *testing.T) {
	f := newFixture(t, nil)
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.principal = Principal{Tenant: "acme"}
	if _, ok := f.mgr.ClaimForCheck("d1"); !ok {
		t.Fatal("claim refused")
	}
	if _, ok := f.mgr.ClaimFor("d1"); ok {
		t.Fatal("a backup claimed a device a check holds")
	}
	if !f.mgr.Checking("d1") || f.mgr.Capturing("d1") {
		t.Fatal("the claim kind is wrong")
	}
	st := f.decode(f.do(http.MethodGet, "/api/devices/d1/config/status", ""))
	if st["checking"] != true || st["capturing"] != false {
		t.Fatalf("status = %v, want checking=true capturing=false", st)
	}
	w := f.do(http.MethodPost, "/api/devices/d1/config/backup", "")
	if w.Code != http.StatusTooManyRequests || !strings.Contains(w.Body.String(), "check is running") {
		t.Fatalf("backup during a check = %d %s", w.Code, w.Body.String())
	}
	f.mgr.Release("d1")
	if _, err := f.mgr.Capture(context.Background(), f.devices["d1"], "acme", TriggerScheduled); err != nil && errors.Is(err, ErrInFlight) {
		t.Fatal("the claim was not released")
	}
}

// fakeSync is the injected configdrift seam.
type fakeSync struct {
	mu       sync.Mutex
	started  []string
	startErr error
	diff     SyncDiff
	diffErr  error
	asked    []string
}

func (s *fakeSync) StartCheck(_ context.Context, dev Device, owner, trigger string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.startErr != nil {
		return "", s.startErr
	}
	s.started = append(s.started, dev.ID+"|"+owner+"|"+trigger)
	return "job-1", nil
}

func (s *fakeSync) ObservedDiff(_ context.Context, tenant string, cross bool, dev Device) (SyncDiff, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.asked = append(s.asked, tenant+"|"+dev.ID)
	return s.diff, s.diffErr
}

func TestSyncRoutesAreNotClaimedWithoutTheSeam(t *testing.T) {
	f := newFixture(t, nil)
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	for _, p := range []string{"/api/devices/d1/config/sync", "/api/devices/d1/config/sync/diff"} {
		if f.api.ServeDeviceSubroute(httptest.NewRecorder(), httptest.NewRequest(http.MethodPost, p, nil)) {
			t.Fatalf("%s was claimed with no sync wired", p)
		}
	}
}

func TestSyncNowRoute(t *testing.T) {
	f := newFixture(t, nil)
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.addDevice("g1", "globex", "Cisco IOS-XE")
	fs := &fakeSync{}
	f.api.WithSync(fs)
	f.principal = Principal{Tenant: "acme", Subject: "alice"}

	w := f.do(http.MethodPost, "/api/devices/d1/config/sync", "")
	if w.Code != http.StatusAccepted {
		t.Fatalf("sync now = %d %s", w.Code, w.Body.String())
	}
	if len(fs.started) != 1 || fs.started[0] != "d1|acme|manual:alice" {
		t.Fatalf("started = %v (owner from the device, trigger from the principal)", fs.started)
	}
	if acts := f.auditActions(); len(acts) != 1 || acts[0] != "config_sync_trigger" {
		t.Fatalf("a manual sync must be audited: %v", acts)
	}
	// Foreign device: 404, nothing started.
	if w := f.do(http.MethodPost, "/api/devices/g1/config/sync", ""); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant sync = %d, want 404", w.Code)
	}
	if w := f.do(http.MethodGet, "/api/devices/d1/config/sync", ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET sync = %d", w.Code)
	}
	fs.startErr = ErrSyncDisabled
	if w := f.do(http.MethodPost, "/api/devices/d1/config/sync", ""); w.Code != http.StatusConflict ||
		!strings.Contains(w.Body.String(), "turned off") {
		t.Fatalf("sync off = %d %s", w.Code, w.Body.String())
	}
	fs.startErr = ErrInFlight
	if w := f.do(http.MethodPost, "/api/devices/d1/config/sync", ""); w.Code != http.StatusTooManyRequests {
		t.Fatalf("busy = %d", w.Code)
	}
	// No vendor command → refused at the click, never started.
	fs.startErr = nil
	f.addDevice("d3", "acme", "Mystery OS")
	n := len(fs.started)
	if w := f.do(http.MethodPost, "/api/devices/d3/config/sync", ""); w.Code != http.StatusConflict {
		t.Fatalf("unsupported platform = %d", w.Code)
	}
	if len(fs.started) != n {
		t.Fatal("a refused preflight started a check")
	}
}

func TestSyncDiffRoute(t *testing.T) {
	f := newFixture(t, nil)
	f.addDevice("d1", "acme", "Cisco IOS-XE")
	f.addDevice("g1", "globex", "Cisco IOS-XE")
	fs := &fakeSync{diff: SyncDiff{GoldenSHA: strings.Repeat("a", 64), ObservedSHA: strings.Repeat("b", 64),
		ObservedAt: time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC), Added: 2, Removed: 1, Unified: "-x\n+y\n"}}
	f.api.WithSync(fs)
	f.principal = Principal{Tenant: "acme"}

	w := f.do(http.MethodGet, "/api/devices/d1/config/sync/diff", "")
	if w.Code != http.StatusOK {
		t.Fatalf("diff = %d %s", w.Code, w.Body.String())
	}
	body := f.decode(w)
	if body["from"] != strings.Repeat("a", 64) || body["to"] != strings.Repeat("b", 64) || body["added"] != float64(2) {
		t.Fatalf("diff body = %v", body)
	}
	found := false
	for _, a := range f.audits {
		if a["action"] == "config_sync_diff_read" && a["sensitive"] == true {
			found = true
		}
	}
	if !found {
		t.Fatalf("a diff read is a SENSITIVE read and must be audited: %v", f.audits)
	}
	if w := f.do(http.MethodGet, "/api/devices/g1/config/sync/diff", ""); w.Code != http.StatusNotFound {
		t.Fatalf("cross-tenant diff = %d, want 404", w.Code)
	}
	if len(fs.asked) != 1 {
		t.Fatalf("the seam was asked for a foreign device: %v", fs.asked)
	}
	fs.diffErr = ErrNotFound
	if w := f.do(http.MethodGet, "/api/devices/d1/config/sync/diff", ""); w.Code != http.StatusNotFound {
		t.Fatalf("no drift = %d, want 404", w.Code)
	}
}

func TestObservedStoreSealsBindsAndOverwrites(t *testing.T) {
	sealer := &fakeSealer{active: true}
	dir := t.TempDir()
	o, err := NewObservedStore(dir, sealer)
	if err != nil {
		t.Fatal(err)
	}
	cfg := sampleConfig("edge-01")
	if err := o.Put("Acme", "d1", cfg); err != nil {
		t.Fatal(err)
	}
	// On disk: sealed, 0600, under a 0700 directory, and no plaintext.
	var files []string
	_ = filepath.Walk(o.Root(), func(p string, info os.FileInfo, _ error) error {
		if info != nil && !info.IsDir() {
			files = append(files, p)
		}
		return nil
	})
	if len(files) != 1 {
		t.Fatalf("observed files = %v, want exactly one", files)
	}
	info, _ := os.Stat(files[0])
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("observed blob mode = %v", info.Mode().Perm())
	}
	raw, _ := os.ReadFile(files[0])
	if strings.Contains(string(raw), canaryEnableSecret) || strings.Contains(string(raw), "hostname") {
		t.Fatal("PLAINTEXT ON DISK")
	}
	if dinfo, _ := os.Stat(o.Root()); dinfo.Mode().Perm() != 0o700 {
		t.Fatalf("observed dir mode = %v", dinfo.Mode().Perm())
	}
	got, err := o.Get("acme", "d1")
	if err != nil || got != cfg {
		t.Fatalf("Get = %v", err)
	}
	// Bound to tenant AND device: another tenant's key, or another device's
	// slot, does not open it.
	if _, err := o.Get("globex", "d1"); err == nil {
		t.Fatal("observed copy readable under another tenant")
	}
	// Copy the file into another tenant's slot: the AAD still refuses.
	if err := o.Put("globex", "d1", "placeholder"); err != nil {
		t.Fatal(err)
	}
	gp, _ := o.pathFor("globex", "d1")
	if err := os.WriteFile(gp, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	if txt, err := o.Get("globex", "d1"); err == nil && txt == cfg {
		t.Fatal("CONFUSED DEPUTY: acme's sealed observed copy opened as globex's")
	}
	// One file per device: a second Put overwrites in place.
	if err := o.Put("acme", "d1", sampleConfig("edge-02")); err != nil {
		t.Fatal(err)
	}
	if got, _ := o.Get("acme", "d1"); !strings.Contains(got, "edge-02") {
		t.Fatal("Put must overwrite the device's one observed copy")
	}
	if err := o.Delete("acme", "d1"); err != nil {
		t.Fatal(err)
	}
	if _, err := o.Get("acme", "d1"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after Delete = %v", err)
	}
	if err := o.Delete("acme", "d1"); err != nil {
		t.Fatal("Delete must be idempotent")
	}
	// Seg-colliding ids get distinct files.
	_ = o.Put("acme", "a.b", "one")
	_ = o.Put("acme", "a-b", "two")
	if a, _ := o.Get("acme", "a.b"); a != "one" {
		t.Fatalf("Seg-colliding device ids overwrote each other: %q", a)
	}
}

func TestObservedStoreRefusesADormantSealer(t *testing.T) {
	if _, err := NewObservedStore(t.TempDir(), &fakeSealer{active: false}); err == nil {
		t.Fatal("a dormant sealer would write plaintext; the store must refuse it")
	}
}
