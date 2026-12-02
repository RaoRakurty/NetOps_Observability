// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"netops/backend/internal/configstore"
)

// sync_test.go — the read-only sync check (owner requirement 2026-12-02: "Sync
// should work independent of backup. Sync is just verifying of any config
// changes to golden config").

// fakeReader is the device: it counts dials and returns a scripted config.
type fakeReader struct {
	mu       sync.Mutex
	running  map[string]string
	errs     map[string]error
	claims   map[string]bool
	dials    int
	block    chan struct{} // when set, ReadRunning waits on it
	active   int32
	maxSeen  int32
	refuseAt map[string]bool
}

func newFakeReader() *fakeReader {
	return &fakeReader{running: map[string]string{}, errs: map[string]error{}, claims: map[string]bool{}, refuseAt: map[string]bool{}}
}

func (r *fakeReader) ClaimForCheck(id string) (string, bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.claims[id] || r.refuseAt[id] {
		return "", false
	}
	r.claims[id] = true
	return "job-" + id, true
}

func (r *fakeReader) Release(id string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.claims, id)
}

func (r *fakeReader) ReadRunning(ctx context.Context, dev configstore.Device) (string, configstore.Vendor, error) {
	n := atomic.AddInt32(&r.active, 1)
	defer atomic.AddInt32(&r.active, -1)
	for {
		m := atomic.LoadInt32(&r.maxSeen)
		if n <= m || atomic.CompareAndSwapInt32(&r.maxSeen, m, n) {
			break
		}
	}
	if r.block != nil {
		select {
		case <-r.block:
		case <-ctx.Done():
			return "", configstore.VendorCisco, ctx.Err()
		}
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dials++
	if err := r.errs[dev.ID]; err != nil {
		return "", configstore.VendorCisco, err
	}
	return r.running[dev.ID], configstore.VendorCisco, nil
}

func (r *fakeReader) dialCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dials
}

// memObserved is a tenant-binding observed store: a value written for one
// tenant does not open under another (the AAD property the real store has).
type memObserved struct {
	mu   sync.Mutex
	rows map[string]string // tenant|device → "seal:<tenant>|<device>|<b64>"
	puts int
	dels int
}

func newMemObserved() *memObserved { return &memObserved{rows: map[string]string{}} }

func (o *memObserved) Put(tenant, device, plaintext string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.puts++
	o.rows[tenant+"|"+device] = seal(tenant + "|" + device + "|" + plaintext)
	return nil
}

func (o *memObserved) Get(tenant, device string) (string, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	v, ok := o.rows[tenant+"|"+device]
	if !ok {
		return "", configstore.ErrNotFound
	}
	txt, err := unseal(v)
	if err != nil {
		return "", err
	}
	prefix := tenant + "|" + device + "|"
	if !strings.HasPrefix(txt, prefix) {
		return "", errors.New("aad mismatch")
	}
	return strings.TrimPrefix(txt, prefix), nil
}

func (o *memObserved) Delete(tenant, device string) error {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.dels++
	delete(o.rows, tenant+"|"+device)
	return nil
}

func (o *memObserved) has(tenant, device string) bool {
	o.mu.Lock()
	defer o.mu.Unlock()
	_, ok := o.rows[tenant+"|"+device]
	return ok
}

// countingStore wraps the file store to count row writes and touches.
type countingStore struct {
	*FileStore
	mu      sync.Mutex
	puts    int
	touches map[string]int
}

func (c *countingStore) Put(ctx context.Context, tenant string, cross bool, s State) error {
	c.mu.Lock()
	c.puts++
	c.mu.Unlock()
	return c.FileStore.Put(ctx, tenant, cross, s)
}

func (c *countingStore) Touch(ctx context.Context, tenant string, t []Touch) error {
	c.mu.Lock()
	if c.touches == nil {
		c.touches = map[string]int{}
	}
	c.touches[tenant]++
	c.mu.Unlock()
	return c.FileStore.Touch(ctx, tenant, t)
}

func (c *countingStore) putCount() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.puts
}

type syncFixture struct {
	*fixture
	reader   *fakeReader
	observed *memObserved
	store    *countingStore
	syncer   *Syncer
	enabled  atomic.Bool
	cadence  time.Duration
	devices  map[string][]configstore.Device
	audits   []string
	auditMu  sync.Mutex
}

func newSyncFixture(t *testing.T, tune func(*SyncDeps)) *syncFixture {
	t.Helper()
	sf := &syncFixture{reader: newFakeReader(), observed: newMemObserved(),
		store: &countingStore{FileStore: NewFileStore("")}, cadence: 30 * time.Minute,
		devices: map[string][]configstore.Device{}}
	sf.enabled.Store(true)
	sf.fixture = newFixture(t, func(d *Deps) {
		d.Store = sf.store
		d.Observed = sf.observed
		d.SyncMetrics = NewSyncMetrics()
		d.AuditVerdict = func(tenant, dev, action string, detail map[string]any) {
			sf.auditMu.Lock()
			defer sf.auditMu.Unlock()
			sf.audits = append(sf.audits, fmt.Sprintf("%s/%s/%s:%v->%v", tenant, dev, action, detail["from"], detail["to"]))
		}
	})
	d := SyncDeps{
		Eval: sf.eval, Reader: sf.reader,
		Tenants: func() []string { return []string{"acme", "globex"} },
		Devices: func(tenant string) []configstore.Device { return sf.devices[tenant] },
		Enabled: sf.enabled.Load,
		Cadence: func() time.Duration { return sf.cadence },
	}
	if tune != nil {
		tune(&d)
	}
	s, err := NewSyncer(d)
	if err != nil {
		t.Fatalf("NewSyncer: %v", err)
	}
	sf.syncer = s
	return sf
}

func dev(tenant, id string) configstore.Device {
	return configstore.Device{ID: id, Name: id + "-name", Address: "10.0.0.9", Vendor: "Cisco IOS-XE", TenantID: tenant}
}

// seedGolden stores a sealed version and marks it golden — exactly what a
// backup + "Set golden" leave behind.
func (sf *syncFixture) seedGolden(t *testing.T, tenant, device, text string) string {
	t.Helper()
	sha := configstore.SHA256Hex(text)
	ref, err := sf.blobs.Put(tenant, device, sha, seal(text))
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := sf.vers.Put(ctx, tenant, false, configstore.Version{TenantID: tenant, DeviceID: device, SHA: sha,
		CapturedAt: sf.now, BlobRef: ref, Vendor: string(configstore.VendorCisco), Status: configstore.StatusOK}); err != nil {
		t.Fatal(err)
	}
	if err := sf.vers.SetGolden(ctx, tenant, false, device, sha); err != nil {
		t.Fatal(err)
	}
	return sha
}

func (sf *syncFixture) versionCount(t *testing.T, tenant, device string) int {
	t.Helper()
	rows, err := sf.vers.List(context.Background(), tenant, false, device)
	if err != nil {
		t.Fatal(err)
	}
	return len(rows)
}

func (sf *syncFixture) row(t *testing.T, tenant, device string) State {
	t.Helper()
	st, ok, err := sf.store.Get(context.Background(), tenant, false, device)
	if err != nil || !ok {
		t.Fatalf("no row for %s/%s: ok=%v err=%v", tenant, device, ok, err)
	}
	return sf.eval.overlay(st)
}

func TestCheckWritesNoVersionAndNoVersionBlob(t *testing.T) {
	sf := newSyncFixture(t, nil)
	golden := cfgText("edge-01")
	sf.seedGolden(t, "acme", "d1", golden)
	sf.reader.running["d1"] = cfgText("edge-02") // drifted: the case most tempted to store
	versionsBefore, blobsBefore := sf.versionCount(t, "acme", "d1"), len(sf.blobs.rows)

	st, err := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateDrifted {
		t.Fatalf("state = %q, want drifted", st.State)
	}
	if got := sf.versionCount(t, "acme", "d1"); got != versionsBefore {
		t.Fatalf("a sync check stored a version: %d → %d rows", versionsBefore, got)
	}
	if got := len(sf.blobs.rows); got != blobsBefore {
		t.Fatalf("a sync check wrote a version blob: %d → %d", blobsBefore, got)
	}
	if st.CheckMethod != MethodCheck || st.CheckedBy != "scheduled" {
		t.Fatalf("method/trigger = %q/%q", st.CheckMethod, st.CheckedBy)
	}
}

func TestCheckLegacyNormalizedGoldenIsInSync(t *testing.T) {
	sf := newSyncFixture(t, nil)
	running := cfgText("edge-01")
	// A golden sealed by an older normalizer: the same configuration with the
	// leading blank lines the newer one drops. Its sha differs; Equivalent must
	// still call it equal.
	legacy := "\n\n" + running
	if configstore.SHA256Hex(legacy) == configstore.SHA256Hex(running) {
		t.Fatal("precondition: the legacy golden must have a different sha")
	}
	if !configstore.Equivalent(legacy, running) {
		t.Fatal("precondition: Equivalent must see through the old normal form")
	}
	sf.seedGolden(t, "acme", "d1", legacy)
	sf.reader.running["d1"] = running
	st, _ := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
	if st.State != StateInSync {
		t.Fatalf("legacy-normalized golden = %q, want in_sync", st.State)
	}
	if st.LastVerifiedAt.IsZero() {
		t.Fatal("an in_sync check must stamp last_verified_at")
	}
}

func TestCheckNoGoldenIsNoBaselineWithoutDialling(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sf.reader.running["d1"] = cfgText("edge-01")
	st, err := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
	if err != nil {
		t.Fatal(err)
	}
	if st.State != StateNoBaseline {
		t.Fatalf("state = %q, want no_baseline", st.State)
	}
	if n := sf.reader.dialCount(); n != 0 {
		t.Fatalf("a device with no golden was dialled %d time(s)", n)
	}
	if sf.versionCount(t, "acme", "d1") != 0 {
		t.Fatal("owner decision (2): sync NEVER stores a version to make a baseline")
	}
}

func TestCheckUnreadableGoldenIsUnknownWithoutDialling(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sha := sf.seedGolden(t, "acme", "d1", cfgText("edge-01"))
	// The sealed blob is gone (or corrupt): the golden cannot be opened.
	for k := range sf.blobs.rows {
		sf.blobs.rows[k] = "seal:!!!not-base64"
	}
	st, _ := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
	if st.State != StateUnknown || st.LastError != ReasonGoldenUnreadable {
		t.Fatalf("unreadable golden = %q (%q), want unknown with the reason", st.State, st.LastError)
	}
	if st.GoldenSHA != sha {
		t.Fatalf("the golden sha must survive: %q", st.GoldenSHA)
	}
	if sf.reader.dialCount() != 0 {
		t.Fatal("a check that cannot compare must not dial")
	}
}

func TestCheckFailedReadAndCLIRefusalAreUnknownWithReason(t *testing.T) {
	for name, cause := range map[string]error{
		"cli refusal": fmt.Errorf("%w: %% Invalid input detected", configstore.ErrCLIRefused),
		"no login":    configstore.ErrNoCredential,
		"unreachable": errors.New("dial tcp 10.0.0.9:22: i/o timeout"),
	} {
		t.Run(name, func(t *testing.T) {
			sf := newSyncFixture(t, nil)
			sf.seedGolden(t, "acme", "d1", cfgText("edge-01"))
			// A previous green verdict must NOT survive the failure.
			sf.reader.running["d1"] = cfgText("edge-01")
			if st, _ := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled"); st.State != StateInSync {
				t.Fatalf("precondition: %q", st.State)
			}
			sf.reader.errs["d1"] = cause
			st, _ := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
			if st.State != StateUnknown {
				t.Fatalf("state = %q, want unknown", st.State)
			}
			if strings.TrimSpace(st.LastError) == "" {
				t.Fatal("unknown must carry the reason")
			}
		})
	}
}

func TestCheckRestoredToGoldenIsInSyncAndDropsTheObservedCopy(t *testing.T) {
	sf := newSyncFixture(t, nil)
	golden := cfgText("edge-01")
	sf.seedGolden(t, "acme", "d1", golden)

	sf.reader.running["d1"] = cfgText("edge-02")
	st, _ := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
	if st.State != StateDrifted || st.ObservedSHA == "" || st.DriftSince.IsZero() {
		t.Fatalf("drifted row = %+v", st)
	}
	if !sf.observed.has("acme", "d1") {
		t.Fatal("a drifted check must keep the one observed copy for the diff")
	}
	diff, err := sf.eval.ObservedDiff(context.Background(), "acme", false, dev("acme", "d1"))
	if err != nil {
		t.Fatalf("diff: %v", err)
	}
	if diff.Added+diff.Removed == 0 || diff.ObservedSHA != st.ObservedSHA {
		t.Fatalf("diff = %+v", diff)
	}
	if strings.Contains(diff.Unified, canarySecret) {
		t.Fatal("the sync diff must be rendered REDACTED")
	}

	// The operator puts the box back: the next check is in sync, and the
	// observed copy is gone.
	sf.reader.running["d1"] = golden
	st, _ = sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
	if st.State != StateInSync {
		t.Fatalf("restored to golden = %q, want in_sync", st.State)
	}
	if st.ObservedSHA != "" || !st.DriftSince.IsZero() || sf.observed.has("acme", "d1") {
		t.Fatalf("the observed copy must be deleted on return to in_sync: %+v", st)
	}
	if _, err := sf.eval.ObservedDiff(context.Background(), "acme", false, dev("acme", "d1")); !errors.Is(err, configstore.ErrNotFound) {
		t.Fatalf("diff of an in-sync device = %v, want not found", err)
	}
	if st.ChangedAt.IsZero() {
		t.Fatal("a restore the check saw is a configuration move (changed_at)")
	}
}

// TestBackupRestoredToGoldenIsInSync is the defect the owner reported through
// the backup path: a capture identical to golden but different from the
// previous capture used to store `changed` → "Not in sync".
func TestBackupRestoredToGoldenIsInSync(t *testing.T) {
	sf := newSyncFixture(t, nil)
	golden, drifted := cfgText("edge-01"), cfgText("edge-02")
	sf.eval.Observe(context.Background(), withGolden(withPrevious(event("acme", "d1", drifted), golden), golden))
	if st := sf.row(t, "acme", "d1"); st.State != StateDrifted || !sf.observed.has("acme", "d1") {
		t.Fatalf("precondition drifted: %+v", st)
	}
	v := sf.eval.Observe(context.Background(), withGolden(withPrevious(event("acme", "d1", golden), drifted), golden))
	if v.State != StateChanged {
		t.Fatalf("the version timeline still says changed: %q", v.State)
	}
	st := sf.row(t, "acme", "d1")
	if st.State != StateInSync || sf.observed.has("acme", "d1") {
		t.Fatalf("restored-to-golden badge = %+v, want in_sync with no observed copy", st)
	}
}

func TestUnchangedVerdictIsBatchedNotWrittenPerCheck(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sf.seedGolden(t, "acme", "d1", cfgText("edge-01"))
	sf.reader.running["d1"] = cfgText("edge-01")
	ctx := context.Background()
	sf.syncer.Check(ctx, dev("acme", "d1"), "acme", "scheduled")
	afterFirst := sf.store.putCount()
	for i := 0; i < 5; i++ {
		sf.now = sf.now.Add(time.Minute)
		sf.syncer.Check(ctx, dev("acme", "d1"), "acme", "scheduled")
	}
	if got := sf.store.putCount(); got != afterFirst {
		t.Fatalf("an unchanged verdict wrote the row %d more time(s)", got-afterFirst)
	}
	// The read overlays the pending touch: "checked just now" is true now.
	st, _, _ := sf.eval.StatusFor(ctx, "acme", false, "d1")
	if st.LastChecked == nil || !st.LastChecked.Equal(sf.now) {
		t.Fatalf("status last_checked_at = %v, want %v (overlay)", st.LastChecked, sf.now)
	}
	sf.eval.FlushTouches(ctx)
	if sf.store.touches["acme"] != 1 {
		t.Fatalf("flush = %v, want ONE batch for the tenant", sf.store.touches)
	}
	raw, _, _ := sf.store.Get(ctx, "acme", false, "d1") // the raw row: Get is not overlaid
	if !raw.LastCheckedAt.Equal(sf.now) || !raw.LastVerifiedAt.Equal(sf.now) {
		t.Fatalf("flushed stamps = %v / %v, want %v", raw.LastCheckedAt, raw.LastVerifiedAt, sf.now)
	}
}

// TestDriftedFindingOnTransitionOnlyAndNoConfigText: the bus hears the
// transition into drifted once — not every check — and never a config line.
func TestDriftedFindingOnTransitionOnlyAndNoConfigText(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sf.seedGolden(t, "acme", "d1", cfgText("edge-01"))
	sf.reader.running["d1"] = cfgText("edge-02")
	ctx := context.Background()
	for i := 0; i < 3; i++ {
		sf.syncer.Check(ctx, dev("acme", "d1"), "acme", "scheduled")
	}
	recs := sf.bus.records()
	if len(recs) != 1 {
		t.Fatalf("published %d records for one transition, want 1", len(recs))
	}
	b, err := json.Marshal(recs[0].Value)
	if err != nil {
		t.Fatal(err)
	}
	wire := string(b)
	for _, banned := range []string{canaryConfigLine, canarySecret, "hostname edge-02"} {
		if strings.Contains(wire, banned) {
			t.Fatalf("CONFIG TEXT ON THE BUS: %q in %s", banned, wire)
		}
	}
	if !strings.Contains(wire, "config-observed") {
		t.Fatalf("a check's drifted finding must point at the observed copy: %s", wire)
	}
	// The verdict transitions are audited (none → drifted), the repeats are not.
	if len(sf.audits) != 1 {
		t.Fatalf("audits = %v, want exactly the one transition", sf.audits)
	}
}

func TestSchedulerRespectsTheFeatureSwitch(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sf.devices["acme"] = []configstore.Device{dev("acme", "d1")}
	sf.enabled.Store(false)
	n := sf.syncer.tickOnce(context.Background(), func(job) bool { return true })
	if n != 0 {
		t.Fatalf("dispatched %d with sync off", n)
	}
	if sf.syncer.Hint("acme", "d1", "syslog") {
		t.Fatal("a hint was accepted with sync off")
	}
	if _, err := sf.syncer.StartCheck(context.Background(), dev("acme", "d1"), "acme", "manual:u"); !errors.Is(err, configstore.ErrSyncDisabled) {
		t.Fatalf("Sync now with sync off = %v, want ErrSyncDisabled", err)
	}
	// Turned back on (live): the next tick schedules again.
	sf.enabled.Store(true)
	sf.now = sf.now.Add(31 * time.Minute)
	sf.syncer.tickOnce(context.Background(), func(job) bool { return true })
	sf.now = sf.now.Add(31 * time.Minute)
	if n := sf.syncer.tickOnce(context.Background(), func(job) bool { return true }); n == 0 {
		// The device's slot comes round within one window.
		t.Fatal("re-enabled sync dispatched nothing within a window")
	}
}

func TestSchedulerBudgetAndQueueOverflowAreCountedNotQueued(t *testing.T) {
	sf := newSyncFixture(t, func(d *SyncDeps) { d.PullsPerMinute = 3 })
	for i := 0; i < 10; i++ {
		sf.devices["acme"] = append(sf.devices["acme"], dev("acme", fmt.Sprintf("d%02d", i)))
	}
	ctx := context.Background()
	sf.syncer.tickOnce(ctx, func(job) bool { return true }) // slots every device
	sf.now = sf.now.Add(31 * time.Minute)                   // every slot has come round
	got := []job{}
	n := sf.syncer.tickOnce(ctx, func(j job) bool { got = append(got, j); return true })
	if n != 3 || len(got) != 3 {
		t.Fatalf("dispatched %d with a budget of 3/min", n)
	}
	snap := sf.eval.deps.SyncMetrics.Snapshot()
	if snap["skipped:budget"] != 7 || snap["queue_depth"] != 7 {
		t.Fatalf("overflow must be COUNTED: %v", snap)
	}
	// A full worker queue is counted too, and the device stays due (no queue).
	sf.now = sf.now.Add(time.Minute) // refills 3 tokens
	n = sf.syncer.tickOnce(ctx, func(job) bool { return false })
	if n != 0 || sf.eval.deps.SyncMetrics.Snapshot()["skipped:queue_full"] == 0 {
		t.Fatalf("queue_full not counted: n=%d %v", n, sf.eval.deps.SyncMetrics.Snapshot())
	}
}

func TestSchedulerWorkerPoolIsBounded(t *testing.T) {
	sf := newSyncFixture(t, func(d *SyncDeps) {
		d.Workers = 3
		d.PullsPerMinute = 1000
		d.Tick = 5 * time.Millisecond
	})
	for i := 0; i < 20; i++ {
		id := fmt.Sprintf("d%02d", i)
		sf.devices["acme"] = append(sf.devices["acme"], dev("acme", id))
		sf.seedGolden(t, "acme", id, cfgText(id))
		sf.reader.running[id] = cfgText(id)
	}
	sf.reader.block = make(chan struct{})
	// Every device due now.
	sf.syncer.tickOnce(context.Background(), func(job) bool { return false })
	sf.now = sf.now.Add(31 * time.Minute)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { sf.syncer.Run(ctx); close(done) }()
	deadline := time.Now().Add(2 * time.Second)
	for atomic.LoadInt32(&sf.reader.active) < 3 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // give an unbounded pool the chance to overshoot
	if m := atomic.LoadInt32(&sf.reader.maxSeen); m != 3 {
		t.Fatalf("max concurrent device reads = %d, want exactly the pool size 3", m)
	}
	close(sf.reader.block)
	cancel()
	<-done
}

func TestSchedulerBackoffAfterFailure(t *testing.T) {
	sf := newSyncFixture(t, func(d *SyncDeps) { d.MaxBackoff = 2 * time.Hour })
	sf.syncer.period = 30 * time.Minute
	for fails, want := range map[int]time.Duration{1: 30 * time.Minute, 2: time.Hour, 3: 2 * time.Hour, 9: 2 * time.Hour} {
		if got := sf.syncer.backoff(fails); got != want {
			t.Errorf("backoff(%d) = %v, want %v", fails, got, want)
		}
	}
	// Through finish(): an unknown verdict pushes the device out; success resets.
	k := stateKey{"acme", "d1"}
	sf.syncer.entries[k] = &schedEntry{tenant: "acme", offset: time.Minute}
	sf.syncer.finish(k, State{State: StateUnknown}, nil)
	sf.syncer.finish(k, State{State: StateUnknown}, nil)
	if e := sf.syncer.entries[k]; e.fails != 2 || !e.nextDue.Equal(sf.now.Add(time.Hour)) {
		t.Fatalf("after two failures: fails=%d next=%v", e.fails, e.nextDue)
	}
	sf.syncer.finish(k, State{State: StateInSync}, nil)
	if e := sf.syncer.entries[k]; e.fails != 0 || e.nextDue.Sub(sf.now) > 30*time.Minute {
		t.Fatalf("success must reset the backoff: %+v", e)
	}
}

func TestSlotsSpreadAcrossTheWindow(t *testing.T) {
	period := 5 * time.Minute
	buckets := make([]int, 5)
	for i := 0; i < 1000; i++ {
		off := slotOffset("acme", fmt.Sprintf("dev-%04d", i), period)
		if off < 0 || off >= period {
			t.Fatalf("offset %v outside the window", off)
		}
		buckets[int(off/time.Minute)]++
	}
	for i, n := range buckets {
		if n < 120 || n > 280 { // 200 expected per minute; a herd would be ~1000
			t.Fatalf("minute %d holds %d of 1000 devices — slots are not spread: %v", i, n, buckets)
		}
	}
	now := time.Date(2026, 12, 2, 10, 2, 0, 0, time.UTC)
	next := nextSlot(now, 4*time.Minute, period)
	if !next.After(now) || next.Sub(now) > period {
		t.Fatalf("nextSlot = %v", next)
	}
}

func TestHintDebounceCoalesces(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sf.devices["acme"] = []configstore.Device{dev("acme", "d1")}
	ctx := context.Background()
	sf.syncer.tickOnce(ctx, func(job) bool { return true }) // slot the device (not due yet)
	if !sf.syncer.Hint("acme", "d1", "syslog") {
		t.Fatal("first hint not accepted")
	}
	for i := 0; i < 5; i++ {
		if sf.syncer.Hint("acme", "d1", "syslog") {
			t.Fatal("a hint inside the debounce window started another check")
		}
	}
	// Before the debounce elapses nothing runs.
	got := []job{}
	collect := func(j job) bool { got = append(got, j); return true }
	sf.now = sf.now.Add(20 * time.Second)
	sf.syncer.tickOnce(ctx, collect)
	if len(got) != 0 {
		t.Fatalf("hinted check ran before the debounce: %v", got)
	}
	sf.now = sf.now.Add(30 * time.Second)
	sf.syncer.tickOnce(ctx, collect)
	if len(got) != 1 || got[0].trigger != "hint:syslog" {
		t.Fatalf("after the debounce: %+v, want ONE hint:syslog check", got)
	}
	snap := sf.eval.deps.SyncMetrics.Snapshot()
	if snap["hints:syslog:accepted"] != 1 || snap["hints:syslog:coalesced"] != 5 {
		t.Fatalf("hint counters = %v", snap)
	}
	// A hint for a device the scheduler does not cover is ignored, not run.
	sf.syncer.Hint("acme", "not-mine", "syslog")
	sf.syncer.tickOnce(ctx, collect)
	if sf.eval.deps.SyncMetrics.Snapshot()["hints:syslog:ignored"] != 1 || len(got) != 1 {
		t.Fatalf("an ineligible device's hint must be ignored: %v", sf.eval.deps.SyncMetrics.Snapshot())
	}
}

func TestStartCheckClaimsAndRefusesABusyDevice(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sf.reader.refuseAt["d1"] = true // a backup holds the device
	if _, err := sf.syncer.StartCheck(context.Background(), dev("acme", "d1"), "acme", "manual:u"); !errors.Is(err, configstore.ErrInFlight) {
		t.Fatalf("busy device = %v, want ErrInFlight", err)
	}
	if _, err := sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled"); !errors.Is(err, configstore.ErrInFlight) {
		t.Fatalf("busy device check = %v, want ErrInFlight", err)
	}
	if sf.eval.deps.SyncMetrics.Snapshot()["skipped:in_flight"] != 1 {
		t.Fatal("a busy device must be counted")
	}
}

func TestRemovedDeviceLosesItsObservedCopy(t *testing.T) {
	exists := map[string]bool{"d1": true}
	sf := newSyncFixture(t, func(d *SyncDeps) { d.Exists = func(id string) bool { return exists[id] } })
	sf.devices["acme"] = []configstore.Device{dev("acme", "d1")}
	sf.seedGolden(t, "acme", "d1", cfgText("edge-01"))
	sf.reader.running["d1"] = cfgText("edge-02")
	ctx := context.Background()
	sf.syncer.Check(ctx, dev("acme", "d1"), "acme", "scheduled")
	sf.syncer.tickOnce(ctx, func(job) bool { return false })
	if !sf.observed.has("acme", "d1") {
		t.Fatal("precondition: observed copy kept")
	}
	sf.devices["acme"] = nil
	delete(exists, "d1")
	sf.syncer.tickOnce(ctx, func(job) bool { return false })
	if sf.observed.has("acme", "d1") || sf.row(t, "acme", "d1").ObservedSHA != "" {
		t.Fatal("a removed device's observed copy must be deleted")
	}
}

func TestObservedCopyIsBoundToItsTenant(t *testing.T) {
	sf := newSyncFixture(t, nil)
	sf.seedGolden(t, "acme", "d1", cfgText("edge-01"))
	sf.reader.running["d1"] = cfgText("edge-02")
	sf.syncer.Check(context.Background(), dev("acme", "d1"), "acme", "scheduled")
	// globex asking for the same device id gets nothing: no row in its scope.
	if _, err := sf.eval.ObservedDiff(context.Background(), "globex", false, dev("globex", "d1")); !errors.Is(err, configstore.ErrNotFound) {
		t.Fatalf("cross-tenant diff = %v, want not found", err)
	}
	if _, err := sf.observed.Get("globex", "d1"); err == nil {
		t.Fatal("an observed copy opened under another tenant")
	}
}

func TestLegacyChangedRowsReadHonestly(t *testing.T) {
	g := "g"
	for name, tc := range map[string]struct {
		in   State
		want string
	}{
		"restored to golden": {State{State: StateChanged, GoldenSHA: g, LastSHA: g}, StateInSync},
		"no golden":          {State{State: StateChanged, LastSHA: "x"}, StateNoBaseline},
		"off golden":         {State{State: StateChanged, GoldenSHA: g, LastSHA: "x"}, StateUnknown},
		"already new":        {State{State: StateDrifted}, StateDrifted},
	} {
		if got := legacyState(tc.in).State; got != tc.want {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
	if st := toStatus(State{State: "garbage"}); st.State != StateUnknown {
		t.Fatalf("an unrecognised stored state must read unknown, got %q", st.State)
	}
}

func TestSettingsClosedSetAndPlatformOnlyWrite(t *testing.T) {
	kv := &memKV{}
	now := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)
	st, err := NewSettingsStore(kv, "/data/config_sync_settings.json", func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if st.Cadence() != 30*time.Minute {
		t.Fatalf("default cadence = %v", st.Cadence())
	}
	for _, bad := range []int{0, 1, 10, 45, 90, -5} {
		if _, err := st.Set(bad, "u"); !errors.Is(err, ErrInvalidCadence) {
			t.Errorf("cadence %d accepted", bad)
		}
	}
	if _, err := st.Set(5, "owner"); err != nil || st.Cadence() != 5*time.Minute {
		t.Fatalf("set 5 = %v / %v", err, st.Cadence())
	}
	// A stored value outside the set (a hand-edited file) reads as the default.
	kv.b = []byte(`{"cadence_minutes": 1}`)
	now = now.Add(time.Minute) // past the cache
	if st.Cadence() != 30*time.Minute {
		t.Fatalf("an out-of-set stored cadence = %v, want the default", st.Cadence())
	}
	if normalizeCadence(time.Millisecond) != 30*time.Minute {
		t.Fatal("the scheduler must never run at an unlisted cadence")
	}
}

type memKV struct {
	mu sync.Mutex
	b  []byte
}

func (m *memKV) Load(string) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.b == nil {
		return nil, errNotExist
	}
	return m.b, nil
}

func (m *memKV) Save(_ string, b []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.b = append([]byte(nil), b...)
	return nil
}

var errNotExist = fs.ErrNotExist

func TestSettingsAPIWriteIsPlatformOnlyAndRefusesUnknownFields(t *testing.T) {
	st, err := NewSettingsStore(&memKV{}, "k", func() time.Time { return time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}
	var who SettingsPrincipal
	audits := 0
	api, err := NewSettingsAPI(SettingsAPIDeps{
		Store:     st,
		Authz:     func(http.ResponseWriter, *http.Request) (SettingsPrincipal, bool) { return who, true },
		Audit:     func(*http.Request, string, string, map[string]any) { audits++ },
		WriteJSON: testWriteJSON, WriteError: testWriteError,
		LogError: func(string, map[string]any) {},
	})
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, body string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		api.ServeHTTP(w, httptest.NewRequest(method, "/api/config/sync-settings", strings.NewReader(body)))
		return w
	}
	// A tenant user reads, cannot write.
	who = SettingsPrincipal{Subject: "tenant-admin", CanWrite: false}
	if w := do(http.MethodGet, ""); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"cadence_minutes":30`) {
		t.Fatalf("GET = %d %s", w.Code, w.Body.String())
	}
	if w := do(http.MethodPut, `{"cadence_minutes":5}`); w.Code != http.StatusForbidden {
		t.Fatalf("tenant PUT = %d, want 403", w.Code)
	}
	// The platform owner writes from the closed set only; a tenant_id in the
	// body is refused, never honoured.
	who = SettingsPrincipal{Subject: "owner", CanWrite: true}
	for _, bad := range []string{`{"cadence_minutes":7}`, `{"cadence_minutes":5,"tenant_id":"acme"}`, `nope`} {
		if w := do(http.MethodPut, bad); w.Code != http.StatusBadRequest {
			t.Fatalf("PUT %s = %d, want 400", bad, w.Code)
		}
	}
	if w := do(http.MethodPut, `{"cadence_minutes":15}`); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"cadence_minutes":15`) {
		t.Fatalf("owner PUT = %d %s", w.Code, w.Body.String())
	}
	if audits != 1 {
		t.Fatalf("audits = %d, want the one successful write", audits)
	}
	if w := do(http.MethodDelete, ""); w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("DELETE = %d", w.Code)
	}
}

func TestSyncMetricsExposition(t *testing.T) {
	m := NewSyncMetrics()
	m.Check(MethodCheck, StateInSync)
	m.Check(MethodBackup, StateDrifted)
	m.Hint("syslog", "accepted")
	m.Skip("budget")
	m.SetQueue(4, 120)
	for i := 0; i < maxHintSources+5; i++ {
		m.Hint(fmt.Sprintf("src%d", i), "accepted")
	}
	var b strings.Builder
	m.Write(&b)
	out := b.String()
	for _, want := range []string{
		`netops_config_sync_checks_total{method="check",outcome="in_sync"} 1`,
		`netops_config_sync_checks_total{method="backup",outcome="drifted"} 1`,
		`netops_config_sync_hints_total{source="syslog",outcome="accepted"} 1`,
		`netops_config_sync_skipped_total{reason="budget"} 1`,
		`netops_config_sync_queue_depth 4`,
		`netops_config_sync_oldest_verdict_age_seconds 120`,
		`source="other"`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("exposition is missing %s:\n%s", want, out)
		}
	}
	if n := strings.Count(out, "netops_config_sync_hints_total{"); n > maxHintSources+1 {
		t.Fatalf("hint source label is unbounded: %d series", n)
	}
	if got := boundSource("  Sys-Log.Bridge!! "); got != "sys_log_bridge" {
		t.Fatalf("boundSource = %q", got)
	}
}
