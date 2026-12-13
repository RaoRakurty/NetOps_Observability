// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/configstore"
)

// checker.go — the SYNC CHECK: is the device's running configuration the golden
// one? (owner requirement 2026-12-02: "Sync should work independent of backup.
// Sync is just verifying of any config changes to golden config.")
//
// A check is read-only end to end:
//
//	golden?  ── none ─────────────→ no_baseline   (no dial; never stores a version)
//	   │     ── unreadable ───────→ unknown       (no dial)
//	   ▼
//	claim the device (shared with backup — one session per device, ever)
//	   ▼
//	ReadRunning (configstore: same command, gateway, normalizer, refusals)
//	   │     ── failed / refused ─→ unknown + reason
//	   ▼
//	Equivalent(golden, running) ──→ in_sync       (the ONLY path to in_sync)
//	                     else ────→ drifted       (+ one sealed observed copy)
//
// It writes no version row and no version blob: the verdict goes through the
// one writer (verdict.go), and a drifted check does NOT trigger a backup.

// RunningReader is what a check needs from the config module.
// *configstore.Manager satisfies it; tests inject a fake.
type RunningReader interface {
	// ClaimForCheck takes the device's single-flight claim (shared with the
	// backup). ok=false means the device is busy.
	ClaimForCheck(deviceID string) (string, bool)
	// Release drops a claim taken by ClaimForCheck.
	Release(deviceID string)
	// ReadRunning pulls the normalized running configuration. It stores
	// nothing.
	ReadRunning(ctx context.Context, dev configstore.Device) (string, configstore.Vendor, error)
}

// Sync scheduler bounds and defaults (§9).
const (
	DefaultSyncWorkers        = 16
	MaxSyncWorkers            = 256
	DefaultSyncPullsPerMinute = 600
	MaxSyncPullsPerMinute     = 100000
	DefaultSyncTick           = 15 * time.Second
	DefaultSyncFlushEvery     = 2 * time.Minute
	DefaultHintDebounce       = 45 * time.Second
	DefaultSyncMaxBackoff     = 4 * time.Hour
	// DefaultSyncCheckTimeout bounds ONE check end to end; the gateway's own
	// capture timeout bounds the device read inside it.
	DefaultSyncCheckTimeout = 2 * time.Minute
	// maxPendingHints bounds the hint map; a hint past it is dropped and
	// counted.
	maxPendingHints = 50000
	// maxReasonBytes bounds a stored unknown reason.
	maxReasonBytes = 512
)

// EnvSyncFeatureFlag is the live switch (Platform → Features). It reads ON
// unless it is exactly "false" (featureflags OnUnlessFalse): with
// configuration backup running, sync runs too unless an administrator turns it
// off.
const EnvSyncFeatureFlag = "FEATURE_CONFIG_SYNC"

// Reasons a check could not compare (operator sentences; stored in last_error).
const (
	ReasonBaselineLookup = "The golden baseline could not be looked up, so the configuration was not compared with it."
	ReasonCheckFailed    = "The running configuration could not be read: "
)

// SyncDeps are the scheduler's injected collaborators (§5). Every field is
// REQUIRED unless its comment says otherwise.
type SyncDeps struct {
	// Eval is the verdict writer and the source of the golden baseline.
	// Required.
	Eval *Evaluator
	// Reader pulls the running configuration. Required.
	Reader RunningReader
	// Tenants lists the tenants to check, in a stable order. Required.
	Tenants func() []string
	// Devices returns ONE tenant's devices eligible for a check (§3a: the
	// caller applies the tenant filter and the monitoring gate). Required.
	Devices func(tenant string) []configstore.Device
	// Exists reports whether a device still exists anywhere; a device that left
	// the eligible set AND no longer exists has its observed copy deleted.
	// Optional: nil never deletes on disappearance.
	Exists func(deviceID string) bool
	// Enabled is the LIVE feature switch, read every tick and on every manual
	// check. Required.
	Enabled func() bool
	// Cadence is the LIVE full-pull period (Settings), read every tick.
	// Required.
	Cadence func() time.Duration

	// Workers bounds concurrent checks; <= 0 uses DefaultSyncWorkers.
	Workers int
	// PullsPerMinute is the global device-pull budget; <= 0 uses the default.
	PullsPerMinute int
	// Tick, FlushEvery, Debounce, MaxBackoff, CheckTimeout: <= 0 uses the
	// defaults above.
	Tick         time.Duration
	FlushEvery   time.Duration
	Debounce     time.Duration
	MaxBackoff   time.Duration
	CheckTimeout time.Duration
	// HintMaxAge is the oldest reported change HintChange still turns into an
	// early check; <= 0 uses DefaultHintMaxAge.
	HintMaxAge time.Duration
}

// Syncer runs sync checks: on its own schedule, on a hint, and on "Sync now".
type Syncer struct {
	d    SyncDeps
	eval *Evaluator

	mu      sync.Mutex
	entries map[stateKey]*schedEntry
	hints   map[stateKey]hintEntry
	seeded  map[string]bool // tenants whose last_checked_at was loaded
	seen    map[stateKey]time.Time
	period  time.Duration
	tokens  float64
	refill  time.Time
	started time.Time
}

// NewSyncer validates the deps, failing CLOSED on an incomplete set.
func NewSyncer(d SyncDeps) (*Syncer, error) {
	missing := make([]string, 0, 6)
	check := func(name string, ok bool) {
		if !ok {
			missing = append(missing, name)
		}
	}
	check("Eval", d.Eval != nil)
	check("Reader", d.Reader != nil)
	check("Tenants", d.Tenants != nil)
	check("Devices", d.Devices != nil)
	check("Enabled", d.Enabled != nil)
	check("Cadence", d.Cadence != nil)
	if len(missing) > 0 {
		return nil, fmt.Errorf("configdrift: SyncDeps missing required fields: %s", strings.Join(missing, ", "))
	}
	d.Workers = clampInt(d.Workers, DefaultSyncWorkers, 1, MaxSyncWorkers)
	d.PullsPerMinute = clampInt(d.PullsPerMinute, DefaultSyncPullsPerMinute, 1, MaxSyncPullsPerMinute)
	d.Tick = durOr(d.Tick, DefaultSyncTick)
	d.FlushEvery = durOr(d.FlushEvery, DefaultSyncFlushEvery)
	d.Debounce = durOr(d.Debounce, DefaultHintDebounce)
	d.MaxBackoff = durOr(d.MaxBackoff, DefaultSyncMaxBackoff)
	d.CheckTimeout = durOr(d.CheckTimeout, DefaultSyncCheckTimeout)
	return &Syncer{
		d: d, eval: d.Eval,
		entries: map[stateKey]*schedEntry{}, hints: map[stateKey]hintEntry{},
		seeded: map[string]bool{}, seen: map[stateKey]time.Time{},
		tokens: float64(d.PullsPerMinute),
	}, nil
}

func clampInt(v, def, lo, hi int) int {
	if v <= 0 {
		v = def
	}
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func durOr(v, def time.Duration) time.Duration {
	if v <= 0 {
		return def
	}
	return v
}

func (s *Syncer) now() time.Time { return s.eval.deps.Now().UTC() }

// Check claims the device and runs ONE sync check under the caller's trigger.
// configstore.ErrInFlight when the device is busy (a backup or another check).
func (s *Syncer) Check(ctx context.Context, dev configstore.Device, tenant, trigger string) (State, error) {
	if _, ok := s.d.Reader.ClaimForCheck(dev.ID); !ok {
		s.eval.deps.SyncMetrics.Skip("in_flight")
		return State{}, configstore.ErrInFlight
	}
	defer s.d.Reader.Release(dev.ID)
	return s.checkClaimed(ctx, dev, tenant, trigger), nil
}

// StartCheck implements configstore.SyncService ("Sync now"): claim, then run
// the check detached from the request, bounded by its own timeout (§9).
func (s *Syncer) StartCheck(ctx context.Context, dev configstore.Device, owner, trigger string) (string, error) {
	if !s.d.Enabled() {
		return "", configstore.ErrSyncDisabled
	}
	job, ok := s.d.Reader.ClaimForCheck(dev.ID)
	if !ok {
		return "", configstore.ErrInFlight
	}
	go func() {
		defer s.d.Reader.Release(dev.ID)
		cctx, cancel := context.WithTimeout(ctx, s.d.CheckTimeout)
		defer cancel()
		s.checkClaimed(cctx, dev, owner, trigger)
	}()
	return job, nil
}

// ObservedDiff implements configstore.SyncService by delegating to the
// evaluator, which owns the stores.
func (s *Syncer) ObservedDiff(ctx context.Context, tenant string, cross bool, dev configstore.Device) (configstore.SyncDiff, error) {
	return s.eval.ObservedDiff(ctx, tenant, cross, dev)
}

// checkClaimed is the check proper. The caller holds the claim, so the verdict
// is written while no backup of the device can be writing one.
func (s *Syncer) checkClaimed(ctx context.Context, dev configstore.Device, tenant, trigger string) State {
	tenant = NormTenant(tenant)
	at := s.now()
	base := verdict{Tenant: tenant, Device: dev, Method: MethodCheck, Trigger: trigger, At: at}

	golden, ok, err := s.eval.deps.Versions.Golden(ctx, tenant, false, dev.ID)
	if err != nil {
		v := base
		v.State, v.Reason = StateUnknown, ReasonBaselineLookup
		s.eval.deps.LogWarn("golden baseline lookup failed during a sync check", map[string]any{
			"device": dev.ID, "error": s.eval.deps.Scrub(err.Error())})
		return s.eval.record(ctx, v)
	}
	if !ok {
		// Owner decision 2026-12-02 (2): no golden → "No baseline", decided
		// without dialling, and a check never stores a version to make one.
		v := base
		v.State = StateNoBaseline
		return s.eval.record(ctx, v)
	}
	goldenText, err := s.eval.deps.Open(golden)
	if err != nil {
		v := base
		v.State, v.Reason, v.GoldenSHA = StateUnknown, ReasonGoldenUnreadable, golden.SHA
		s.eval.deps.LogWarn("golden baseline could not be unsealed during a sync check", map[string]any{
			"device": dev.ID, "sha": golden.SHA, "error": s.eval.deps.Scrub(err.Error())})
		return s.eval.record(ctx, v)
	}

	pullStart := s.now()
	running, vendor, err := s.d.Reader.ReadRunning(ctx, dev)
	// Our own session on the device, successful or not (a refused login still
	// raises the controller's login event): hints it causes are self-echoes.
	s.eval.own.note(stateKey{tenant, dev.ID}, pullStart, s.now())
	if err != nil {
		v := base
		v.State, v.GoldenSHA = StateUnknown, golden.SHA
		v.Reason = s.failureReason(err)
		return s.eval.record(ctx, v)
	}
	sha := configstore.SHA256Hex(running)
	v := base
	v.GoldenSHA, v.Vendor = golden.SHA, vendor
	if sha == golden.SHA || configstore.Equivalent(goldenText, running) {
		// The ONLY way to in_sync: a full comparison. A golden sealed by an
		// older normalizer still compares equal (Equivalent).
		v.State = StateInSync
		return s.eval.record(ctx, v)
	}
	res := configstore.Diff(vendor, goldenText, running)
	v.State, v.Added, v.Removed = StateDrifted, res.Added, res.Removed
	v.ObservedSHA, v.Observed = sha, running
	return s.eval.record(ctx, v)
}

// failureReason is the operator sentence for a failed read: the classified one
// when configstore knows it, else the scrubbed error, bounded.
func (s *Syncer) failureReason(err error) string {
	reason, known := configstore.FailureReason(err)
	if !known {
		// A failure the operator can act on reads as its sentence (no login,
		// unreachable, auth rejected …) — the scrubber caps raw text at a few
		// dozen bytes, which cut "network is unreachable" to "unreac…".
		if known, ok := configstore.FailureReason(err); ok {
			reason = ReasonCheckFailed + known
		} else {
			reason = ReasonCheckFailed + s.eval.deps.Scrub(err.Error())
		}
	}
	if len(reason) > maxReasonBytes {
		reason = reason[:maxReasonBytes]
	}
	return reason
}

// Metrics exposes the sync counters for the /metrics writer.
func (s *Syncer) Metrics() *SyncMetrics {
	if s == nil {
		return nil
	}
	return s.eval.deps.SyncMetrics
}

var (
	_ configstore.SyncService = (*Syncer)(nil)
	_ RunningReader           = (*configstore.Manager)(nil)
)
