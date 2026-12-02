// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/configstore"
)

// verdict.go — the ONE writer of the sync verdict.
//
// Two producers feed it and neither writes the state row itself:
//
//   - a SYNC CHECK (checker.go): a read-only pull compared with golden, which
//     stores no version (owner requirement 2026-12-02: "Sync should work
//     independent of backup");
//   - a BACKUP capture (Evaluator.Observe / OnFailure), which already has the
//     running configuration in hand.
//
// One writer is what keeps the two from contradicting each other: whichever ran
// last decides, with the same rules, and the row says which one it was
// (check_method) and who asked (checked_by).
//
// WRITE ECONOMY (§9, "verdict ≤ 5 min old at thousands of devices"): a row is
// written only when the verdict CHANGES — state, baseline, observed
// configuration, reason. An unchanged verdict is a Touch, batched per tenant and
// flushed every few minutes (FlushTouches): one statement per tenant instead of
// one row write per device per check. Reads overlay the pending touches, so
// "checked 3 min ago" is true the moment the check finishes.

// ObservedBlobs is the sealed observed-configuration store
// (configstore.ObservedStore satisfies it). Optional on Deps: without it a
// drifted verdict is still recorded, only the diff is unavailable.
type ObservedBlobs interface {
	Put(tenant, deviceID, plaintext string) error
	Get(tenant, deviceID string) (string, error)
	Delete(tenant, deviceID string) error
}

// maxPendingTouches bounds the touch buffer (§9). Reaching it forces a flush
// rather than growing the map.
const maxPendingTouches = 100000

// touchFlushTimeout bounds one flush (§9: all IO has a timeout).
const touchFlushTimeout = 30 * time.Second

// verdict is one computed sync verdict, before it is written.
type verdict struct {
	Tenant string
	Device configstore.Device
	State  string
	Reason string // unknown only; already scrubbed

	GoldenSHA   string
	ObservedSHA string // drifted only
	Observed    string // drifted only — plaintext IN MEMORY, sealed or dropped
	Vendor      configstore.Vendor
	Added       int
	Removed     int

	Method  string // MethodCheck | MethodBackup
	Trigger string
	At      time.Time

	// Backup-only: the capture stamps, and whether the configuration moved
	// since the previous capture (it sets changed_at, which the assistant's
	// change history reads).
	Capture     bool
	LastSHA     string
	LastCapture time.Time
	ConfigMoved bool
}

// touchBuffer holds unchanged verdicts awaiting the batched write.
type touchBuffer struct {
	mu   sync.Mutex
	rows map[stateKey]Touch
}

func (b *touchBuffer) add(k stateKey, t Touch) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rows == nil {
		b.rows = map[stateKey]Touch{}
	}
	if cur, ok := b.rows[k]; ok {
		t = mergeTouch(cur, t)
	}
	b.rows[k] = t
	return len(b.rows)
}

func (b *touchBuffer) drop(k stateKey) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.rows, k)
}

func (b *touchBuffer) get(k stateKey) (Touch, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	t, ok := b.rows[k]
	return t, ok
}

func (b *touchBuffer) take() map[stateKey]Touch {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := b.rows
	b.rows = map[stateKey]Touch{}
	return out
}

// requeue puts a batch the store refused back, merging with anything newer and
// never growing past the bound. It returns how many touches were dropped.
func (b *touchBuffer) requeue(k []stateKey, t []Touch) int {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.rows == nil {
		b.rows = map[stateKey]Touch{}
	}
	dropped := 0
	for i := range k {
		if cur, ok := b.rows[k[i]]; ok {
			b.rows[k[i]] = mergeTouch(t[i], cur)
			continue
		}
		if len(b.rows) >= maxPendingTouches {
			dropped++
			continue
		}
		b.rows[k[i]] = t[i]
	}
	return dropped
}

// mergeTouch keeps the later check (with its trigger) and the later
// verification.
func mergeTouch(a, b Touch) Touch {
	out := a
	if b.CheckedAt.After(out.CheckedAt) {
		out.CheckedAt, out.CheckedBy, out.CheckMethod = b.CheckedAt, b.CheckedBy, b.CheckMethod
	}
	if b.VerifiedAt.After(out.VerifiedAt) {
		out.VerifiedAt = b.VerifiedAt
	}
	return out
}

// record writes one verdict through the single writer and returns the row as it
// now reads.
func (e *Evaluator) record(ctx context.Context, v verdict) State {
	tenant := NormTenant(v.Tenant)
	key := stateKey{tenant, v.Device.ID}
	prev, found, err := e.deps.Store.Get(ctx, tenant, false, v.Device.ID)
	if err != nil {
		e.deps.LogWarn("previous sync verdict unreadable", map[string]any{
			"device": v.Device.ID, "error": e.deps.Scrub(err.Error())})
		found = false
	}
	if found {
		prev = e.overlay(prev)
	}
	next := prev
	if !found {
		next = State{}
	}
	next.TenantID, next.DeviceID = tenant, v.Device.ID
	next.State, next.LastError = v.State, v.Reason
	if v.State != StateUnknown {
		next.GoldenSHA, next.Added, next.Removed = v.GoldenSHA, v.Added, v.Removed
	} else if v.GoldenSHA != "" {
		next.GoldenSHA = v.GoldenSHA
	}
	at := v.At.UTC()
	next.LastCheckedAt, next.CheckedBy, next.CheckMethod = at, v.Trigger, v.Method
	if v.State == StateInSync {
		next.LastVerifiedAt = at
	}
	if v.State == StateDrifted {
		if !found || prev.State != StateDrifted || prev.DriftSince.IsZero() {
			next.DriftSince = at
		}
	} else {
		next.DriftSince = time.Time{}
	}
	e.applyObserved(&next, prev, found, v)
	if v.Capture {
		next.LastSHA, next.LastCapture = v.LastSHA, v.LastCapture.UTC()
	}
	if v.ConfigMoved || checkSawConfigMove(prev, found, next, v) {
		next.ChangedAt = at
	}

	if verdictChanged(prev, found, next, v) {
		next.UpdatedAt = e.deps.Now().UTC()
		if err := e.deps.Store.Put(ctx, tenant, false, next); err != nil {
			e.deps.LogError("sync verdict was not stored", map[string]any{
				"device": v.Device.ID, "error": e.deps.Scrub(err.Error())})
		} else {
			e.touches.drop(key)
		}
	} else {
		var verified time.Time
		if v.State == StateInSync {
			verified = at
		}
		n := e.touches.add(key, Touch{DeviceID: v.Device.ID, CheckedAt: at, VerifiedAt: verified,
			CheckedBy: v.Trigger, CheckMethod: v.Method})
		if n >= maxPendingTouches {
			e.FlushTouches(ctx)
		}
	}

	e.deps.Metrics.SetState(tenant, v.Device.ID, v.State)
	e.deps.SyncMetrics.Check(v.Method, v.State)

	transition := !found || prev.State != next.State
	if next.State == StateDrifted && (transition || prev.ObservedSHA != next.ObservedSHA) {
		// The drifted finding fires on the TRANSITION (or when the drifted
		// configuration itself moved again) — never on every check of a device
		// that is still drifted the same way.
		kind := "config-version"
		if v.Method == MethodCheck {
			kind = "config-observed"
		}
		sha := v.ObservedSHA
		if sha == "" {
			sha = v.LastSHA
		}
		e.emit(ctx, finding(v.Device, tenant, sha, kind, StateDrifted, v.Added, v.Removed, e.deps.Now()))
	}
	if transition {
		from := prev.State
		if !found {
			from = "none"
		}
		e.logInfo("configuration sync verdict changed", map[string]any{
			"device": v.Device.ID, "tenant": configstore.Seg(tenant), "from": from, "to": next.State,
			"method": v.Method})
		// Owner decision 2026-12-02 (4): verdict TRANSITIONS are audited; an
		// unchanged scheduled check is a metric only.
		if e.deps.AuditVerdict != nil {
			detail := map[string]any{"from": from, "to": next.State, "method": v.Method, "trigger": v.Trigger}
			if next.LastError != "" {
				detail["reason"] = next.LastError
			}
			e.deps.AuditVerdict(tenant, v.Device.ID, "config_sync_verdict_changed", detail)
		}
	}
	return next
}

// applyObserved keeps the ONE sealed observed configuration in step with the
// verdict: written (in place) when the drifted configuration is new, deleted
// when the device returns to in_sync or loses its baseline, left alone while
// the state is unknown.
func (e *Evaluator) applyObserved(next *State, prev State, found bool, v verdict) {
	switch v.State {
	case StateDrifted:
		if v.ObservedSHA == "" {
			return
		}
		if found && prev.ObservedSHA == v.ObservedSHA {
			return // already kept; the observed copy is content-identified
		}
		next.ObservedSHA, next.ObservedAt = "", time.Time{}
		if e.deps.Observed == nil {
			return
		}
		if err := e.deps.Observed.Put(next.TenantID, v.Device.ID, v.Observed); err != nil {
			e.deps.SyncMetrics.Skip("observed_write_failed")
			e.deps.LogError("the drifted configuration could not be kept for the diff view", map[string]any{
				"device": v.Device.ID, "error": e.deps.Scrub(err.Error())})
			return
		}
		next.ObservedSHA, next.ObservedAt = v.ObservedSHA, v.At.UTC()
	case StateInSync, StateNoBaseline:
		if prev.ObservedSHA != "" {
			e.deleteObserved(next.TenantID, v.Device.ID)
		}
		next.ObservedSHA, next.ObservedAt = "", time.Time{}
	}
}

func (e *Evaluator) deleteObserved(tenant, deviceID string) {
	if e.deps.Observed == nil {
		return
	}
	if err := e.deps.Observed.Delete(tenant, deviceID); err != nil {
		e.deps.LogWarn("an observed configuration was not deleted", map[string]any{
			"device": deviceID, "error": e.deps.Scrub(err.Error())})
	}
}

// checkSawConfigMove reports whether a CHECK observed the running configuration
// move: between in_sync and drifted, or to a different drifted configuration.
// It feeds changed_at, which the assistant's change history reads.
func checkSawConfigMove(prev State, found bool, next State, v verdict) bool {
	if v.Method != MethodCheck || !found {
		return false
	}
	switch {
	case prev.State == StateInSync && next.State == StateDrifted,
		prev.State == StateDrifted && next.State == StateInSync:
		return true
	case prev.State == StateDrifted && next.State == StateDrifted:
		return v.ObservedSHA != "" && prev.ObservedSHA != "" && prev.ObservedSHA != v.ObservedSHA
	}
	return false
}

// verdictChanged decides between a row write and a batched touch.
func verdictChanged(prev State, found bool, next State, v verdict) bool {
	return !found || v.Capture ||
		prev.State != next.State || prev.GoldenSHA != next.GoldenSHA ||
		prev.ObservedSHA != next.ObservedSHA || prev.LastError != next.LastError ||
		prev.Added != next.Added || prev.Removed != next.Removed ||
		!prev.DriftSince.Equal(next.DriftSince) || !prev.ChangedAt.Equal(next.ChangedAt)
}

// overlay applies a pending touch to a row read from the store, so a reader sees
// the check that just finished, not the last flush.
func (e *Evaluator) overlay(st State) State {
	if t, ok := e.touches.get(stateKey{NormTenant(st.TenantID), st.DeviceID}); ok {
		applyTouch(&st, t)
	}
	return st
}

// FlushTouches writes every pending touch, ONE store call per tenant. A batch
// the store refuses is put back for the next flush (bounded), never lost
// silently.
func (e *Evaluator) FlushTouches(ctx context.Context) {
	if e == nil {
		return
	}
	pending := e.touches.take()
	if len(pending) == 0 {
		return
	}
	byTenant := map[string][]stateKey{}
	for k := range pending {
		byTenant[k.tenant] = append(byTenant[k.tenant], k)
	}
	tenants := make([]string, 0, len(byTenant))
	for t := range byTenant {
		tenants = append(tenants, t)
	}
	sort.Strings(tenants)
	for _, t := range tenants {
		keys := byTenant[t]
		sort.Slice(keys, func(i, j int) bool { return keys[i].device < keys[j].device })
		batch := make([]Touch, 0, len(keys))
		for _, k := range keys {
			batch = append(batch, pending[k])
		}
		fctx, cancel := context.WithTimeout(ctx, touchFlushTimeout)
		err := e.deps.Store.Touch(fctx, t, batch)
		cancel()
		if err != nil {
			dropped := e.touches.requeue(keys, batch)
			e.deps.SyncMetrics.Skip("touch_flush_failed")
			e.deps.LogWarn("check times were not stored; they will be retried", map[string]any{
				"tenant": configstore.Seg(t), "rows": len(batch), "dropped": dropped,
				"error": e.deps.Scrub(err.Error())})
		}
	}
}

// ForgetDevice drops what the sync keeps for a device that no longer exists:
// its observed configuration (sealed blob) and the row's pointer to it. The
// verdict row itself stays, like the device's version history.
func (e *Evaluator) ForgetDevice(ctx context.Context, tenant, deviceID string) {
	if e == nil || deviceID == "" {
		return
	}
	tenant = NormTenant(tenant)
	e.touches.drop(stateKey{tenant, deviceID})
	e.deleteObserved(tenant, deviceID)
	st, ok, err := e.deps.Store.Get(ctx, tenant, false, deviceID)
	if err != nil || !ok || st.ObservedSHA == "" {
		return
	}
	st.ObservedSHA, st.ObservedAt = "", time.Time{}
	st.UpdatedAt = e.deps.Now().UTC()
	if err := e.deps.Store.Put(ctx, tenant, false, st); err != nil {
		e.deps.LogWarn("a removed device's observed configuration pointer was not cleared", map[string]any{
			"device": deviceID, "error": e.deps.Scrub(err.Error())})
	}
}

// ObservedDiff renders golden vs the observed running configuration of a
// drifted device for a caller the HTTP layer has ALREADY authorized for this
// device (configstore.SyncService). Everything is read inside the caller's
// scope; the observed copy is opened under the ROW's tenant, which is the
// device's owner, and its fingerprint is verified before it is shown (§3:
// cached data is validated, never trusted).
func (e *Evaluator) ObservedDiff(ctx context.Context, tenant string, cross bool, dev configstore.Device) (configstore.SyncDiff, error) {
	if e == nil || e.deps.Observed == nil {
		return configstore.SyncDiff{}, configstore.ErrNotFound
	}
	st, ok, err := e.deps.Store.Get(ctx, tenant, cross, dev.ID)
	if err != nil {
		return configstore.SyncDiff{}, err
	}
	if !ok || st.State != StateDrifted || st.ObservedSHA == "" ||
		NormTenant(st.TenantID) != NormTenant(dev.TenantID) {
		return configstore.SyncDiff{}, configstore.ErrNotFound
	}
	golden, ok, err := e.deps.Versions.Golden(ctx, tenant, cross, dev.ID)
	if err != nil {
		return configstore.SyncDiff{}, err
	}
	if !ok {
		return configstore.SyncDiff{}, configstore.ErrNotFound
	}
	goldenText, err := e.deps.Open(golden)
	if err != nil {
		return configstore.SyncDiff{}, err
	}
	observed, err := e.deps.Observed.Get(st.TenantID, dev.ID)
	if errors.Is(err, configstore.ErrNotFound) {
		return configstore.SyncDiff{}, configstore.ErrNotFound
	}
	if err != nil {
		return configstore.SyncDiff{}, err
	}
	if configstore.SHA256Hex(observed) != st.ObservedSHA {
		e.deps.LogWarn("the kept observed configuration does not match its recorded fingerprint; the next check replaces it", map[string]any{
			"device": dev.ID})
		return configstore.SyncDiff{}, configstore.ErrNotFound
	}
	res := configstore.Diff(redactionVendor(golden, dev), goldenText, observed)
	return configstore.SyncDiff{
		GoldenSHA: golden.SHA, ObservedSHA: st.ObservedSHA, ObservedAt: st.ObservedAt,
		Added: res.Added, Removed: res.Removed, Unified: res.Unified, Truncated: res.Truncated,
	}, nil
}

// redactionVendor picks the vendor whose redaction rules render the diff: the
// golden version's own, else the device's platform. Falling back matters — a
// row whose vendor is blank or unrecognised would otherwise be rendered with
// the common rules only, and a vendor's secret syntax would reach the screen.
func redactionVendor(golden configstore.Version, dev configstore.Device) configstore.Vendor {
	if v := configstore.Vendor(golden.Vendor); v != configstore.VendorUnknown {
		if _, ok := configstore.CaptureCommand(v); ok {
			return v
		}
	}
	return configstore.VendorFromPlatform(dev.Platform())
}

func (e *Evaluator) logInfo(msg string, fields map[string]any) {
	if e.deps.LogInfo != nil {
		e.deps.LogInfo(msg, fields)
	}
}
