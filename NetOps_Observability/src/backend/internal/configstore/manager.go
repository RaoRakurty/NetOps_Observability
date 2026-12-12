// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configstore

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

// manager.go — the module runtime: capture orchestration, the jittered
// scheduler, retention, and the single-flight claim behind the 429.

// CaptureEvent is what a drift consumer is handed after every SUCCESSFUL
// capture. It carries the plaintext of the current, previous and golden versions
// IN MEMORY ONLY — the consumer computes a diff SUMMARY from them and must never
// persist or transmit the text (internal/configdrift's contract, enforced by its
// own bus-event test).
type CaptureEvent struct {
	Device     Device
	Tenant     string
	Vendor     Vendor
	CapturedAt time.Time

	SHA     string
	Current string

	PreviousSHA string
	Previous    string
	HasPrevious bool

	GoldenSHA string
	Golden    string
	HasGolden bool
	// GoldenUnreadable is true when a golden baseline IS set but its sealed
	// text could not be opened. HasGolden is false then, and a consumer must not
	// read that as "no baseline": the honest sync verdict is unknown.
	GoldenUnreadable bool

	// BaselineSet is true when THIS capture just became the device's automatic
	// golden baseline (it had none; owner decision 2026-12-01). GoldenSHA == SHA
	// then, and the verdict for the capture is in_sync: it IS the baseline.
	BaselineSet bool

	// Trigger is what started THIS capture (TriggerScheduled or
	// ManualTrigger(subject)) — the sync verdict's checked_by.
	Trigger string
}

// DriftVerdict is what a drift consumer concluded. State is one of the Drift*
// constants; Added/Removed are the diff summary counts.
type DriftVerdict struct {
	State   string
	Added   int
	Removed int
}

// DriftObserver is the injected consumer seam (§4: the config module PRODUCES
// artifacts, consumers subscribe — it never imports one). internal/configdrift
// binds its evaluator here; nil means "no consumer", and capture still works.
type DriftObserver func(ctx context.Context, ev CaptureEvent) DriftVerdict

// NewVersionEvent is handed to the OnNewVersion consumer when a capture stored a
// NEW content-addressed version — i.e. the device's configuration CHANGED since
// the previous successful capture (or this is the device's first one). It is
// METADATA ONLY: no configuration text crosses this seam, so a consumer that
// persists it (the change ledger) can never spill a device's secrets (§8).
type NewVersionEvent struct {
	Device  Device
	Tenant  string
	Version Version // the stored row, including Trigger and the drift verdict
	// PreviousSHA is the content address of the previous successful version;
	// HasPrevious is false on a device's first capture.
	PreviousSHA string
	HasPrevious bool
}

// NewVersionObserver is the optional change-feed seam. An error is COUNTED
// (netops_config_backup_new_version_hook_failures_total) and logged; it never
// fails the capture, because the version is already durable and the change feed
// is derived from it.
type NewVersionObserver func(ctx context.Context, ev NewVersionEvent) error

// CaptureFailure is handed to the observer when a capture could NOT be taken, so
// the badge can report the honest "unknown / unreachable" rather than going
// stale on the last good verdict.
type CaptureFailure struct {
	Device Device
	Tenant string
	At     time.Time
	Reason string // already scrubbed
	// Trigger is what started the failed capture (TriggerScheduled or
	// ManualTrigger(subject)), so the sync verdict it produces says who asked.
	Trigger string
}

// FailureObserver is the failure half of the consumer seam.
type FailureObserver func(ctx context.Context, f CaptureFailure)

// Gate names the permission a route needs. The module/level mapping lives in
// package backend (where the RBAC model lives) and is INJECTED — this package
// states WHAT it needs, never WHO grants it (the secapi precedent).
type Gate int

const (
	// GateRead is per-tenant operator READ access (infrastructure:read).
	GateRead Gate = iota
	// GateWrite is per-tenant operator WRITE access (infrastructure:write):
	// trigger a backup, mark a golden baseline.
	GateWrite
)

// Principal is the caller's already-authorized scope.
//
// It carries the OPERATOR-VISIBILITY restriction as well as the tenant, because
// a device configuration is the box's whole operational blueprint and the
// platform owner's cross-tenant reach is not automatically a right to read it.
// The composition root resolves the restriction (it owns the tenant store); this
// package only obeys it, the same way it only obeys the tenant it is handed.
type Principal struct {
	Tenant  string
	Cross   bool
	Subject string

	// Deny short-circuits the whole subtree to NOTHING. It is set when the
	// caller is the platform operator scoped INTO a tenant whose
	// operator-visibility restriction is in force. A denied principal sees no
	// device here, so it lists no version, reads no configuration text and
	// renders no diff — the same answer logs, flows, metrics, igpmon and the BMP
	// feed give.
	Deny bool

	// ExcludeTenants are tenant ids whose devices must be filtered OUT of a
	// cross-tenant (Global) view. It is normally empty; it is non-empty only for
	// the platform operator while some tenant is restricted.
	ExcludeTenants []string
}

// Admits reports whether this principal may see versions owned by `owner`. It is
// the ONE rule the HTTP surface asks, and it is default-closed: the compliance
// restriction first, then the tenant boundary.
//
// The restriction is checked on the scoped path too, not only the cross one: the
// caller that resolves it never populates ExcludeTenants for a scoped read, so
// asking both costs nothing and cannot be forgotten.
func (p Principal) Admits(owner string) bool {
	if p.Deny {
		return false
	}
	if p.excluded(owner) {
		return false
	}
	return visible(p.Tenant, p.Cross, owner)
}

// excluded reports whether `owner` is hidden from this principal by the
// operator-visibility restriction. Case-insensitive, because a tenant id is an
// opaque handle and the two sides of this comparison are minted by different
// stores.
func (p Principal) excluded(owner string) bool {
	if len(p.ExcludeTenants) == 0 {
		return false
	}
	want := NormTenant(owner)
	for _, id := range p.ExcludeTenants {
		if NormTenant(id) == want {
			return true
		}
	}
	return false
}

// Deps are the module's injected collaborators (§5). Every field is REQUIRED
// unless its comment says otherwise; New refuses an incomplete Deps rather than
// returning a manager that silently captures nothing.
type Deps struct {
	// Now is the clock (tests pin it). Required.
	Now func() time.Time
	// Tenants lists the tenant ids to sweep, in a stable order. Required.
	Tenants func() []string
	// Devices returns ONE tenant's own devices that are ELIGIBLE for capture
	// (§3a: the caller applies the tenant filter and the SSH-feature gate; this
	// package never widens either). Required.
	Devices func(tenant string) []Device
	// LookupDevice resolves one device id for the HTTP path. It returns the
	// device and its owning tenant; ok=false means "no such device", which the
	// handler renders as 404 for a foreign id too. Required.
	LookupDevice func(deviceID string) (Device, bool)
	// Gateway runs the read-only capture command. Required.
	Gateway Gateway
	// Sealer is the platform sealing mechanism. Required.
	Sealer Sealer
	// Blobs is the sealed blob store. Required.
	Blobs BlobStore
	// Store is the version metadata register. Required.
	Store Store
	// Metrics is the Prometheus surface. Optional (nil = no counters).
	Metrics *Metrics
	// OnCapture / OnFailure are the drift consumer seams. Optional.
	OnCapture DriftObserver
	OnFailure FailureObserver
	// OnNewVersion is told about every capture that stored a NEW version (the
	// change ledger's config_capture producer, Iris N-D2). Optional.
	OnNewVersion NewVersionObserver
	// Authz resolves the caller for the HTTP surface. Required.
	Authz func(w http.ResponseWriter, r *http.Request, gate Gate) (Principal, bool)
	// Audit records an API action. `tags` carries the audit classification —
	// this module always passes "sensitive" on a config READ, because the body
	// it returns is a device's configuration. Optional but expected.
	Audit func(r *http.Request, tenant, action string, detail map[string]any)
	// AuditCapture records a capture that had NO request behind it (the
	// scheduler). Optional.
	AuditCapture func(tenant, deviceID, action string, detail map[string]any)
	// WriteJSON / WriteError are the platform's response writers. Required.
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	// LogWarn / LogError are the structured loggers (§10). Required.
	LogWarn  func(msg string, fields map[string]any)
	LogError func(msg string, fields map[string]any)
	// LogInfo records a notable, non-failing event (an automatic baseline).
	// Optional: nil drops info lines, never a warning or an error.
	LogInfo func(msg string, fields map[string]any)
	// Scrub sanitizes an untrusted string before it reaches a log, an audit
	// detail or a stored error (§8 log hygiene). Required.
	Scrub func(string) string

	// Interval is the scheduled cadence; <= 0 uses DefaultInterval.
	Interval time.Duration
	// KeepVersions is per-device retention; clamped to [2, 500].
	KeepVersions int
	// CaptureTimeout bounds ONE device capture; <= 0 uses
	// DefaultCaptureTimeout.
	CaptureTimeout time.Duration
}

func (d Deps) validate() error {
	missing := make([]string, 0, 8)
	check := func(name string, ok bool) {
		if !ok {
			missing = append(missing, name)
		}
	}
	check("Now", d.Now != nil)
	check("Tenants", d.Tenants != nil)
	check("Devices", d.Devices != nil)
	check("LookupDevice", d.LookupDevice != nil)
	check("Gateway", d.Gateway != nil)
	check("Sealer", d.Sealer != nil)
	check("Blobs", d.Blobs != nil)
	check("Store", d.Store != nil)
	check("Authz", d.Authz != nil)
	check("WriteJSON", d.WriteJSON != nil)
	check("WriteError", d.WriteError != nil)
	check("LogWarn", d.LogWarn != nil)
	check("LogError", d.LogError != nil)
	check("Scrub", d.Scrub != nil)
	if len(missing) > 0 {
		return fmt.Errorf("configstore: Deps missing required fields: %s", strings.Join(missing, ", "))
	}
	return nil
}

// Manager is the module runtime.
type Manager struct {
	deps Deps

	// passMu is the scheduler's TryLock non-overlap guard: at most one sweep at
	// a time. A loser YIELDS rather than queueing a redundant sweep behind it.
	passMu sync.Mutex

	// inflight is the per-DEVICE claim set the 429 reads. One capture per device
	// at a time, ticker and manual alike — two SSH sessions racing to write the
	// same version row is exactly the overlap §9 forbids.
	flightMu sync.Mutex
	inflight map[string]claimEntry // device id → the claim holding it

	interval time.Duration
	keep     int
	timeout  time.Duration
}

// New builds a Manager over the injected Deps, failing CLOSED on an incomplete
// Deps and on a dormant sealing provider (§8: this module refuses to run at all
// rather than write device configurations to disk in cleartext).
func New(d Deps) (*Manager, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	if !d.Sealer.Active() {
		return nil, errors.New("configstore: the platform sealing provider is dormant (SEAL_PROVIDER unset) — refusing to store device configurations in cleartext; enable sealing or leave FEATURE_CONFIG_BACKUP off")
	}
	m := &Manager{
		deps:     d,
		inflight: map[string]claimEntry{},
		interval: d.Interval,
		keep:     clampKeep(d.KeepVersions),
		timeout:  d.CaptureTimeout,
	}
	if m.interval <= 0 {
		m.interval = DefaultInterval
	}
	if m.timeout <= 0 {
		m.timeout = DefaultCaptureTimeout
	}
	return m, nil
}

// Metrics exposes the counter set for the /metrics writer.
func (m *Manager) Metrics() *Metrics {
	if m == nil {
		return nil
	}
	return m.deps.Metrics
}

// Interval is the scheduled cadence (the status endpoint's next_scheduled_at).
func (m *Manager) Interval() time.Duration {
	if m == nil {
		return 0
	}
	return m.interval
}

// ── scheduler ───────────────────────────────────────────────────────────────

// Run drives the scheduled sweep until ctx is done. Every interval is fully
// jittered so N replicas never capture in lockstep, and a sweep that is still
// running when the next tick fires is SKIPPED (TryLock), never queued (§9).
func (m *Manager) Run(ctx context.Context) {
	if m == nil {
		return
	}
	// The first check comes a few minutes after start, not a whole interval
	// later. Before 2026-12-07 the first sweep waited interval ±10 % (a day)
	// and every restart reset it, so on an api that restarts more often than
	// daily NO scheduled backup ever ran — the lab's every version was manual.
	// Each check backs up only the devices that are DUE (dueForCapture), so
	// checking often costs one register read per device, not an SSH login.
	timer := time.NewTimer(m.jitteredAround(startupCheckDelay))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			m.SweepDue(ctx)
			timer.Reset(m.jitteredAround(m.checkEvery()))
		}
	}
}

// checkEvery is how often the scheduler looks for due devices: a 24th of the
// backup interval, kept between 5 minutes and an hour.
func (m *Manager) checkEvery() time.Duration {
	return clampDuration(m.interval/24, minDueCheck, maxDueCheck)
}

// failRetry is how soon a device whose LAST attempt failed is tried again: an
// eighth of the interval, between 15 minutes and 3 hours. It is what lets a
// login set after a failed start (the commonest first-day failure) take
// effect within the hour instead of a day later.
func (m *Manager) failRetry() time.Duration {
	return clampDuration(m.interval/8, minFailRetry, maxFailRetry)
}

func clampDuration(d, lo, hi time.Duration) time.Duration {
	if d < lo {
		return lo
	}
	if d > hi {
		return hi
	}
	return d
}

// dueForCapture reports whether a scheduled check should back up dev now:
// never backed up, or its newest SUCCESSFUL backup is older than the interval —
// and in either case its last ATTEMPT (success or failure) is older than
// failRetry, so a device that keeps failing is retried on a bounded cadence
// rather than on every check. A register that cannot be read answers "due":
// skipping a backup is the failure that hides, an extra attempt is not.
func (m *Manager) dueForCapture(ctx context.Context, tenant string, dev Device, now time.Time) bool {
	rows, err := m.deps.Store.List(ctx, tenant, false, dev.ID)
	if err != nil {
		m.deps.LogWarn("version register unreadable — treating the device as due", map[string]any{
			"device": dev.ID, "error": m.deps.Scrub(err.Error())})
		return true
	}
	var lastOK, lastAttempt time.Time
	for _, v := range rows {
		if v.CapturedAt.After(lastAttempt) {
			lastAttempt = v.CapturedAt
		}
		if v.Status == StatusOK && v.CapturedAt.After(lastOK) {
			lastOK = v.CapturedAt
		}
	}
	if !lastAttempt.IsZero() && now.Sub(lastAttempt) < m.failRetry() {
		return false
	}
	return lastOK.IsZero() || now.Sub(lastOK) >= m.interval
}

// SweepDue is the scheduler's pass: Sweep restricted to the devices that are
// due (dueForCapture). It returns how many captures it attempted.
func (m *Manager) SweepDue(ctx context.Context) int {
	return m.sweep(ctx, true)
}

// jitteredAround is d with ±scheduleJitterFrac full jitter, so replicas and
// restarts never check in lockstep (§9). crypto/rand: no seeded package-level
// generator, no shared mutable state.
func (m *Manager) jitteredAround(d time.Duration) time.Duration {
	span := float64(d) * scheduleJitterFrac
	if span <= 0 {
		return d
	}
	n, err := rand.Int(rand.Reader, big.NewInt(int64(2*span)))
	if err != nil {
		return d // fail safe to the un-jittered delay
	}
	if out := time.Duration(float64(d) - span + float64(n.Int64())); out > 0 {
		return out
	}
	return d
}

// Sweep runs ONE bounded pass over every tenant's eligible devices. It returns
// the number of devices attempted (tests assert the TryLock behaviour on it).
func (m *Manager) Sweep(ctx context.Context) int {
	return m.sweep(ctx, false)
}

func (m *Manager) sweep(ctx context.Context, dueOnly bool) int {
	if !m.passMu.TryLock() {
		// A sweep is already running and is doing exactly this work.
		return 0
	}
	defer m.passMu.Unlock()

	attempted := 0
	for _, tenant := range m.deps.Tenants() {
		if ctx.Err() != nil {
			return attempted
		}
		devices := m.deps.Devices(tenant)
		sort.Slice(devices, func(i, j int) bool { return devices[i].ID < devices[j].ID })
		for _, dev := range devices {
			if ctx.Err() != nil {
				return attempted
			}
			if attempted >= maxDevicesPerPass {
				m.deps.LogWarn("scheduled capture pass hit the per-pass device cap", map[string]any{
					"cap": maxDevicesPerPass})
				return attempted
			}
			if dueOnly && !m.dueForCapture(ctx, NormTenant(tenant), dev, m.deps.Now().UTC()) {
				continue
			}
			attempted++
			if _, err := m.Capture(ctx, dev, NormTenant(tenant), TriggerScheduled); err != nil &&
				!errors.Is(err, ErrInFlight) {
				m.deps.LogWarn("scheduled configuration capture failed", map[string]any{
					"device": dev.ID, "tenant": Seg(tenant), "error": m.deps.Scrub(err.Error())})
			}
		}
	}
	return attempted
}

// ── capture ─────────────────────────────────────────────────────────────────

// The two kinds of work that hold a device's single-flight claim. A backup
// (scheduled or manual capture) and a sync check (internal/configdrift's
// read-only comparison with the golden baseline) both dial the device, so they
// share ONE claim: two SSH sessions to the same box at once is the overlap §9
// forbids, whichever module opened them.
const (
	claimBackup = "backup"
	claimCheck  = "check"
)

// claimEntry is one held claim: the job id the API hands back and what kind of
// work holds it (the status endpoint tells "capturing" from "checking").
type claimEntry struct {
	job  string
	kind string
}

// claim takes the single-flight claim for a device, minting the job id. ok=false
// is the 429 condition.
func (m *Manager) claim(deviceID, kind string) (string, bool) {
	m.flightMu.Lock()
	defer m.flightMu.Unlock()
	if _, busy := m.inflight[deviceID]; busy {
		return "", false
	}
	job := newJobID()
	m.inflight[deviceID] = claimEntry{job: job, kind: kind}
	return job, true
}

func (m *Manager) release(deviceID string) {
	m.flightMu.Lock()
	defer m.flightMu.Unlock()
	delete(m.inflight, deviceID)
}

// InFlight reports whether ANY claimed work (a capture or a sync check) is
// running for a device (tests + the 429).
func (m *Manager) InFlight(deviceID string) bool {
	m.flightMu.Lock()
	defer m.flightMu.Unlock()
	_, busy := m.inflight[deviceID]
	return busy
}

// Capturing reports whether a BACKUP of this device is in flight. "Back up now"
// polls it through the status endpoint's `capturing`.
func (m *Manager) Capturing(deviceID string) bool { return m.inFlightKind(deviceID) == claimBackup }

// Checking reports whether a SYNC CHECK of this device is in flight. "Sync now"
// polls it through the status endpoint's `checking`.
func (m *Manager) Checking(deviceID string) bool { return m.inFlightKind(deviceID) == claimCheck }

func (m *Manager) inFlightKind(deviceID string) string {
	if m == nil {
		return ""
	}
	m.flightMu.Lock()
	defer m.flightMu.Unlock()
	return m.inflight[deviceID].kind
}

func newJobID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b) // crypto/rand.Read cannot fail (Go 1.24+ aborts instead)
	return hex.EncodeToString(b)
}

// Capture takes ONE device's running-configuration, normalizes it,
// content-addresses it, seals it, stores it, applies retention and hands the
// result to the drift consumer. It returns the stored version.
//
// The whole body is bounded: a context timeout, a byte cap in the gateway, one
// claim per device, and a retention prune at the end.
func (m *Manager) Capture(ctx context.Context, dev Device, tenant, trigger string) (Version, error) {
	tenant = NormTenant(tenant)
	job, ok := m.claim(dev.ID, claimBackup)
	if !ok {
		m.deps.Metrics.RecordRun(OutcomeSkipped)
		return Version{}, ErrInFlight
	}
	defer m.release(dev.ID)
	return m.captureClaimed(ctx, dev, tenant, trigger, job)
}

// CaptureClaimed runs a capture whose single-flight claim the CALLER already
// holds (the async manual path, which answers 202 before the work starts). The
// caller is responsible for Release.
func (m *Manager) CaptureClaimed(ctx context.Context, dev Device, tenant, trigger, job string) (Version, error) {
	return m.captureClaimed(ctx, dev, NormTenant(tenant), trigger, job)
}

// ClaimFor takes the single-flight claim without capturing (the manual 202
// path). Release MUST be called by the caller.
func (m *Manager) ClaimFor(deviceID string) (string, bool) { return m.claim(deviceID, claimBackup) }

// ClaimForCheck takes the SAME per-device claim for a sync check
// (internal/configdrift), so a check and a backup never dial one device at the
// same time. Release MUST be called by the caller.
func (m *Manager) ClaimForCheck(deviceID string) (string, bool) { return m.claim(deviceID, claimCheck) }

// Release drops a claim taken by ClaimFor.
func (m *Manager) Release(deviceID string) { m.release(deviceID) }

// ReadRunning pulls ONE device's running configuration over the read-only
// gateway and returns it NORMALIZED, with the vendor its normalizer used. It is
// the device-facing half of a capture, shared by the backup (captureClaimed) and
// the sync check (internal/configdrift), so both read a device the same way:
// the profile's one capture command, a PTY shell only for a CLI with no SSH
// exec, the byte cap, the capture timeout, and the two refusals below.
//
// It STORES NOTHING and records nothing: no version row, no blob, no failure
// row, no audit. What a failure means is the caller's to record — a backup files
// it on the timeline, a sync check turns it into an `unknown` verdict.
//
// The caller MUST hold the device's single-flight claim (ClaimFor /
// ClaimForCheck / Capture's own), so two sessions never dial one device.
func (m *Manager) ReadRunning(ctx context.Context, dev Device) (string, Vendor, error) {
	if m == nil {
		return "", "", ErrDisabled
	}
	vendor := VendorFromPlatform(dev.Platform())
	cmd, bound := CaptureCommand(vendor)
	if !bound {
		return "", vendor, ErrNoVendor
	}

	runCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()
	var raw string
	var err error
	if interactive, suffix := CaptureInteractive(vendor); interactive {
		// A CLI that answers no SSH exec (Viptela vEdge): the profile's one
		// command, with its closed pager-off suffix, through a PTY shell.
		ig, ok := m.deps.Gateway.(InteractiveGateway)
		if !ok {
			return "", vendor, ErrInteractiveUnsupported
		}
		if suffix != "" {
			cmd = cmd + " " + suffix
		}
		raw, err = ig.RunInteractive(runCtx, dev, cmd, MaxCaptureBytes)
	} else {
		raw, err = m.deps.Gateway.Run(runCtx, dev, cmd, MaxCaptureBytes)
	}
	if err != nil {
		return "", vendor, err
	}

	normalized := Normalize(vendor, raw)
	if strings.TrimSpace(normalized) == "" {
		return "", vendor, ErrEmptyConfig
	}
	// A CLI that REFUSED the command (exit zero, diagnostic on stdout — EOS
	// answers a privilege-1 `show running-config` exactly this way) must fail
	// the read, never be stored or compared as a configuration. See
	// looksLikeCLIRefusal.
	if line, refused := looksLikeCLIRefusal(normalized); refused {
		return "", vendor, fmt.Errorf("%w: %s", ErrCLIRefused, line)
	}
	return normalized, vendor, nil
}

func (m *Manager) captureClaimed(ctx context.Context, dev Device, tenant, trigger, job string) (Version, error) {
	now := m.deps.Now().UTC()
	normalized, vendor, err := m.ReadRunning(ctx, dev)
	if err != nil {
		m.recordFailure(ctx, dev, tenant, now, err, trigger, job)
		return Version{}, err
	}
	sha := SHA256Hex(normalized)

	// The PREVIOUS successful version, read BEFORE this one is stored — it is
	// the drift comparator and the "unchanged" test.
	prev, hasPrev, err := m.deps.Store.Latest(ctx, tenant, false, dev.ID)
	if err != nil {
		return Version{}, err
	}
	golden, hasGolden, err := m.deps.Store.Golden(ctx, tenant, false, dev.ID)
	if err != nil {
		return Version{}, err
	}

	ver := Version{
		TenantID: tenant, DeviceID: dev.ID, SHA: sha, CapturedAt: now,
		SizeBytes: int64(len(normalized)), Vendor: string(vendor),
		Status: StatusOK, Drift: DriftUnknown, Trigger: trigger,
	}

	outcome := OutcomeUnchanged
	unchanged := hasPrev && prev.SHA == sha
	if hasPrev && !unchanged {
		// A different sha is not yet a different configuration: the previous
		// version may have been sealed by an older normalizer (Equivalent).
		// Treating that as new would store a duplicate, announce a change to
		// the change ledger and flip the device to drifted — none of which
		// happened on the device. An unreadable previous stays "changed".
		if txt, oerr := m.open(tenant, prev); oerr == nil && Equivalent(txt, normalized) {
			unchanged = true
		}
	}
	if unchanged {
		// Content-addressed: an unchanged capture stores NO new blob, it just
		// re-stamps the existing row's captured_at ("last verified").
		ver = prev
		ver.CapturedAt = now
		if err := m.deps.Store.Put(ctx, tenant, false, ver); err != nil {
			return Version{}, err
		}
	} else {
		outcome = OutcomeNew
		sealed, err := m.deps.Sealer.Seal(tenant, BlobField(dev.ID, sha), normalized)
		if err != nil {
			m.recordFailure(ctx, dev, tenant, now, fmt.Errorf("seal: %w", err), trigger, job)
			return Version{}, err
		}
		ref, err := m.deps.Blobs.Put(tenant, dev.ID, sha, sealed)
		if err != nil {
			m.recordFailure(ctx, dev, tenant, now, fmt.Errorf("store blob: %w", err), trigger, job)
			return Version{}, err
		}
		ver.BlobRef = ref
		if err := m.deps.Store.Put(ctx, tenant, false, ver); err != nil {
			m.dropOrphanBlob(ctx, tenant, dev.ID, sha, ref)
			return Version{}, err
		}
		m.deps.Metrics.RecordVersion(int64(len(sealed)))
	}
	m.deps.Metrics.RecordRun(outcome)

	// A device with no golden gets this capture as its automatic baseline.
	baselineSet := false
	if !hasGolden {
		golden, hasGolden, baselineSet = m.autoBaseline(ctx, dev.ID, tenant, ver)
		if baselineSet {
			ver.Golden, ver.GoldenAuto = true, true
		}
	}

	// Hand the capture to the drift consumer, then stamp its verdict on the row.
	verdict := m.observe(ctx, dev, tenant, vendor, now, trigger, ver, normalized, prev, hasPrev, golden, hasGolden, baselineSet)
	if verdict.State != "" {
		ver.Drift, ver.Added, ver.Removed = verdict.State, verdict.Added, verdict.Removed
		if err := m.deps.Store.RecordDrift(ctx, tenant, false, dev.ID, ver.SHA,
			verdict.State, verdict.Added, verdict.Removed); err != nil && !errors.Is(err, ErrNotFound) {
			m.deps.LogWarn("drift verdict not stamped on the version row", map[string]any{
				"device": dev.ID, "error": m.deps.Scrub(err.Error())})
		}
	}

	if outcome == OutcomeNew {
		m.notifyNewVersion(ctx, dev, tenant, ver, prev, hasPrev)
	}

	m.prune(ctx, tenant, dev.ID)
	m.auditCapture(tenant, dev.ID, "config_backup_capture", map[string]any{
		"trigger": trigger, "job_id": job, "sha": ver.SHA,
		"outcome": outcome, "drift": ver.Drift, "size_bytes": ver.SizeBytes,
	})
	return ver, nil
}

// notifyNewVersion hands a NEW version to the change-feed consumer. A refusal is
// counted and logged, never swallowed and never fatal to the capture: the
// version is durable, and failing the capture would record the device as
// unreachable when it is not (§10).
func (m *Manager) notifyNewVersion(ctx context.Context, dev Device, tenant string, ver, prev Version, hasPrev bool) {
	if m.deps.OnNewVersion == nil {
		return
	}
	ev := NewVersionEvent{Device: dev, Tenant: tenant, Version: ver, HasPrevious: hasPrev}
	if hasPrev {
		ev.PreviousSHA = prev.SHA
	}
	if err := m.deps.OnNewVersion(ctx, ev); err != nil {
		m.deps.Metrics.RecordNewVersionHookFailure()
		m.deps.LogWarn("a new configuration version was stored but the change ledger did not record it", map[string]any{
			"device": dev.ID, "sha": ver.SHA, "error": m.deps.Scrub(err.Error())})
	}
}

// autoBaseline makes a stored, successful capture the device's golden baseline
// when it has none (owner decision 2026-12-01: "it should automatically set the
// first copy it backs up … also keep the manual option too"). It returns the
// golden the drift verdict must be made against, and whether THIS capture
// became it.
//
// The precedence is the store's, not this function's: SetAutoGolden is atomic
// and conditional, so an operator's SetGolden that lands first makes it a no-op
// and one that lands after replaces the auto mark. Losing that race is not an
// error — the baseline is re-read so the verdict is made against the operator's
// choice. A device that already had versions but no golden gets its baseline
// HERE, on the next successful capture; no older version is picked for it.
//
// A failure leaves the device without a baseline and is logged; the capture
// itself already succeeded and stays a success, and the next capture tries
// again (§10: observable, never fatal to the artifact).
func (m *Manager) autoBaseline(ctx context.Context, deviceID, tenant string, ver Version) (Version, bool, bool) {
	set, err := m.deps.Store.SetAutoGolden(ctx, tenant, false, deviceID, ver.SHA)
	if err != nil {
		m.deps.LogWarn("the automatic golden baseline was not set; the next successful capture will try again", map[string]any{
			"device": deviceID, "sha": ver.SHA, "error": m.deps.Scrub(err.Error())})
		return Version{}, false, false
	}
	if !set {
		golden, ok, gerr := m.deps.Store.Golden(ctx, tenant, false, deviceID)
		if gerr != nil {
			m.deps.LogWarn("golden baseline unreadable after a concurrent change", map[string]any{
				"device": deviceID, "error": m.deps.Scrub(gerr.Error())})
			return Version{}, false, false
		}
		return golden, ok, false
	}
	golden := ver
	golden.Golden, golden.GoldenAuto = true, true
	// Logged once per device: the mark is set only while the device has no
	// golden, so this cannot repeat until an operator removes every golden.
	if m.deps.LogInfo != nil {
		m.deps.LogInfo("automatic golden baseline set from the first successful capture", map[string]any{
			"device": deviceID, "tenant": Seg(tenant), "sha": ver.SHA})
	}
	m.auditCapture(tenant, deviceID, "config_backup_auto_baseline", map[string]any{
		"sha": ver.SHA, "golden_auto": true,
	})
	return golden, true, true
}

// observe reads the previous/golden plaintext (unsealing only what the consumer
// needs) and asks the drift observer for a verdict.
func (m *Manager) observe(ctx context.Context, dev Device, tenant string, vendor Vendor, now time.Time, trigger string,
	ver Version, normalized string, prev Version, hasPrev bool, golden Version, hasGolden, baselineSet bool) DriftVerdict {
	if m.deps.OnCapture == nil {
		return DriftVerdict{}
	}
	ev := CaptureEvent{
		Device: dev, Tenant: tenant, Vendor: vendor, CapturedAt: now,
		SHA: ver.SHA, Current: normalized, BaselineSet: baselineSet, Trigger: trigger,
	}
	if hasPrev {
		ev.HasPrevious, ev.PreviousSHA = true, prev.SHA
		if prev.SHA == ver.SHA {
			ev.Previous = normalized
		} else if txt, err := m.open(tenant, prev); err == nil {
			ev.Previous = txt
		} else {
			// A previous version we cannot open is NOT "no change" — say so.
			ev.HasPrevious = false
			m.deps.LogWarn("previous configuration version could not be unsealed", map[string]any{
				"device": dev.ID, "sha": prev.SHA, "error": m.deps.Scrub(err.Error())})
		}
	}
	if hasGolden {
		ev.HasGolden, ev.GoldenSHA = true, golden.SHA
		if golden.SHA == ver.SHA {
			ev.Golden = normalized
		} else if txt, err := m.open(tenant, golden); err == nil {
			ev.Golden = txt
		} else {
			ev.HasGolden = false
			m.deps.LogWarn("golden configuration version could not be unsealed", map[string]any{
				"device": dev.ID, "sha": golden.SHA, "error": m.deps.Scrub(err.Error())})
		}
	}
	return m.deps.OnCapture(ctx, ev)
}

// open unseals one stored version's plaintext.
func (m *Manager) open(tenant string, v Version) (string, error) {
	sealed, err := m.deps.Blobs.Get(v.BlobRef)
	if err != nil {
		return "", err
	}
	return m.deps.Sealer.Open(NormTenant(v.TenantID), BlobField(v.DeviceID, v.SHA), sealed)
}

// Open unseals a version the CALLER has already authorized (the version-text and
// diff handlers). It is deliberately not reachable without a Version row that a
// tenant-scoped store read produced.
func (m *Manager) Open(v Version) (string, error) { return m.open(v.TenantID, v) }

// Versions returns ONE device's version rows, newest first, for a caller whose
// scope is already resolved. It is a thin pass-through to the store on purpose:
// the store IS the tenant filter (§3a rule 4), so this adds no rule of its own
// and cannot forget one. A scoped caller therefore gets an EMPTY list for a
// device it may not see — never another tenant's history, and never a signal
// that the device exists elsewhere.
//
// It exists so a consumer outside this package (today: the assistant's
// change-history seam) can read the register through the same path the HTTP
// handlers take, instead of being handed the Store and its unscoped surface.
func (m *Manager) Versions(ctx context.Context, tenant string, cross bool, deviceID string) ([]Version, error) {
	if m == nil {
		return nil, ErrDisabled
	}
	return m.deps.Store.List(ctx, tenant, cross, deviceID)
}

// Version returns ONE stored version's metadata. A foreign or absent
// (device, sha) is ErrNotFound — the two are deliberately indistinguishable.
func (m *Manager) Version(ctx context.Context, tenant string, cross bool, deviceID, sha string) (Version, error) {
	if m == nil {
		return Version{}, ErrDisabled
	}
	return m.deps.Store.Get(ctx, tenant, cross, deviceID, sha)
}

// recordFailure stores the failed capture, counts it and tells the consumer, so
// an unreachable device reports "unknown" rather than silently keeping its last
// green badge (§10).
func (m *Manager) recordFailure(ctx context.Context, dev Device, tenant string, now time.Time, cause error, trigger, job string) {
	m.deps.Metrics.RecordRun(OutcomeFailed)
	// A failure the operator can act on is stored as the sentence that says
	// what to do (FailureReason). Only an unclassified one falls back to the
	// scrubbed raw error — which the log scrubber caps at a few dozen bytes, so
	// storing raw text for the classified cases cut the one actionable word off
	// ("…no config-capture credential co…").
	reason, known := FailureReason(cause)
	if !known {
		reason = m.deps.Scrub(cause.Error())
	}
	if len(reason) > 512 {
		reason = reason[:512]
	}
	row := Version{
		TenantID: tenant, DeviceID: dev.ID,
		// A failed capture has no content, so it has no content address. It is
		// keyed by the attempt instant instead, which keeps the failure visible
		// in the timeline without pretending to be a version.
		SHA:        failureSHA(dev.ID, now),
		CapturedAt: now, Status: StatusFailed, Error: reason,
		Vendor: string(VendorFromPlatform(dev.Platform())), Drift: DriftUnknown,
		Trigger: trigger,
	}
	if err := m.deps.Store.Put(ctx, tenant, false, row); err != nil {
		m.deps.LogError("failed configuration capture was not recorded", map[string]any{
			"device": dev.ID, "error": m.deps.Scrub(err.Error())})
	}
	if m.deps.OnFailure != nil {
		m.deps.OnFailure(ctx, CaptureFailure{Device: dev, Tenant: tenant, At: now, Reason: reason, Trigger: trigger})
	}
	m.auditCapture(tenant, dev.ID, "config_backup_capture_failed", map[string]any{
		"trigger": trigger, "job_id": job, "reason": reason,
	})
	// Prune here too. Every failure path returns before the capture's own prune
	// call, so an outage that runs for weeks would otherwise grow one device's
	// register by a row per sweep with nothing ever trimming it (§9 bounded).
	m.prune(ctx, tenant, dev.ID)
}

// failureSHA mints the synthetic, well-formed version id a failed capture is
// filed under. It is derived from (device, instant) so two failures never
// collide and so it can never be mistaken for a content address of real config.
func failureSHA(deviceID string, at time.Time) string {
	return SHA256Hex("capture-failure\x00" + deviceID + "\x00" + at.UTC().Format(time.RFC3339Nano))
}

// dropOrphanBlob removes the sealed blob a FAILED version write left behind —
// but only once it is sure no surviving row still references it.
//
// The row is the index, so a blob with no row is unreachable garbage and worth
// removing. The catch is that the blob path is CONTENT-ADDRESSED. When a device
// is rolled back to a configuration it held before, the capture's sha matches a
// row the register already holds, and the write we just made overwrote THAT
// row's sealed copy. Deleting it on a failed write would leave a live version
// with no configuration behind it: no text, no diff, no rollback.
//
// So the blob only goes when the register says clearly that nothing references
// it. A register that cannot answer keeps the blob: an unreferenced blob wastes
// disk, a deleted one destroys a configuration, and those are not the same size
// of mistake (§10 — and the outcome is logged either way, never silent).
func (m *Manager) dropOrphanBlob(ctx context.Context, tenant, deviceID, sha, ref string) {
	if ref == "" {
		return
	}
	switch existing, err := m.deps.Store.Get(ctx, tenant, false, deviceID, sha); {
	case err == nil:
		m.deps.LogWarn("kept the sealed configuration of an existing version after a failed capture write",
			map[string]any{"device": deviceID, "sha": sha, "status": existing.Status})
		return
	case !errors.Is(err, ErrNotFound):
		m.deps.LogWarn("could not confirm whether a capture blob is still referenced, so it was kept",
			map[string]any{"device": deviceID, "sha": sha, "error": m.deps.Scrub(err.Error())})
		return
	}
	if err := m.deps.Blobs.Delete(ref); err != nil {
		m.deps.LogWarn("orphaned configuration blob was not deleted", map[string]any{
			"device": deviceID, "sha": sha, "error": m.deps.Scrub(err.Error())})
	}
}

// prune enforces per-device retention and deletes the pruned blobs.
func (m *Manager) prune(ctx context.Context, tenant, deviceID string) {
	removed, err := m.deps.Store.Prune(ctx, tenant, false, deviceID, m.keep)
	if err != nil {
		m.deps.LogWarn("configuration retention prune failed", map[string]any{
			"device": deviceID, "error": m.deps.Scrub(err.Error())})
		return
	}
	for _, v := range removed {
		if v.BlobRef == "" {
			continue
		}
		// A failed capture stored no configuration, so it owns no blob. A blob
		// reference arriving on a failed row is therefore not this row's blob,
		// and deleting it would take a SUCCESSFUL version's sealed copy. Refuse
		// and say so rather than trusting the row (§3, §10).
		if v.Status != StatusOK {
			m.deps.LogWarn("retention refused to delete a blob referenced by a failed capture row", map[string]any{
				"device": deviceID, "sha": v.SHA})
			continue
		}
		if err := m.deps.Blobs.Delete(v.BlobRef); err != nil {
			m.deps.LogWarn("pruned configuration blob was not deleted", map[string]any{
				"device": deviceID, "sha": v.SHA, "error": m.deps.Scrub(err.Error())})
		}
	}
	m.deps.Metrics.RecordPruned(len(removed))
}

func (m *Manager) auditCapture(tenant, deviceID, action string, detail map[string]any) {
	if m.deps.AuditCapture == nil {
		return
	}
	m.deps.AuditCapture(tenant, deviceID, action, detail)
}
