// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"netops/backend/internal/configstore"
	"netops/backend/internal/secbus"
	"netops/backend/internal/secfindings"
)

// evaluator.go — the drift state machine and the ConfigDrift bus emission.
//
// TWO VERDICTS come out of every backup capture, and keeping them apart is the
// 2026-12-02 sync redesign (owner: "Sync is just verifying of any config changes
// to golden config"):
//
// 1. The VERSION TIMELINE verdict, stamped on the version row (classify):
//
//	this capture just BECAME the automatic baseline     → in_sync   ← first
//	sha == previous  and (no golden OR sha == golden)   → in_sync
//	sha != golden    (a golden IS set)                  → drifted   ← outranks
//	sha != previous  (no golden, or golden matches)     → changed
//
// 2. The SYNC verdict, the device's state row (syncVerdictOf → verdict.go's one
// writer), which compares with GOLDEN ONLY:
//
//	this capture just became the automatic baseline     → in_sync
//	a golden is set but cannot be opened                → unknown
//	no golden                                           → no_baseline
//	Equivalent(golden, running)                         → in_sync
//	otherwise                                           → drifted
//
// The old badge read the timeline verdict, so a device RESTORED to its golden —
// different from the backup before it — read "changed" → "Not in sync". The sync
// verdict calls it what it is: in sync.
//
// The same writer takes the read-only sync CHECK's verdicts (checker.go), so a
// backup and a check can never leave contradictory states: the last one to run
// decides, by the same rules.
//
// What a capture still owes the evidence lane: when the configuration changed
// since the previous capture, the correlation engine must not lose that cause,
// so a `changed` ConfigDrift finding is emitted exactly as before — whatever the
// sync verdict. The `drifted` finding is emitted by the writer on the
// TRANSITION into drifted (or when the drifted configuration moves again), from
// a backup or a check alike.

// Record mirrors secbus.Record so the integrator adapts []configdrift.Record to
// its own transport type in one loop — the wiring layer's only import from this
// package stays this package (the seclane precedent).
type Record struct {
	Key   string
	Value any
}

// DeviceRef is the minimal inventory projection the bulk list renders.
type DeviceRef struct {
	ID       string
	Name     string
	TenantID string
}

// Gate / Principal mirror internal/configstore's: this package states WHAT
// permission a route needs, package backend maps it to the RBAC model.
type Gate int

const (
	// GateRead is per-tenant operator READ access (infrastructure:read).
	GateRead Gate = iota
)

// Principal is the caller's already-authorized scope.
//
// It carries the OPERATOR-VISIBILITY restriction as well as the tenant, for the
// same reason internal/configstore's does: a drift row names a device and the
// fingerprint of the configuration running on it, so the platform owner's
// cross-tenant reach is not automatically a right to read it. The composition
// root resolves the restriction (it owns the tenant store); this package only
// obeys it, the same way it only obeys the tenant it is handed.
type Principal struct {
	Tenant  string
	Cross   bool
	Subject string

	// Deny short-circuits the list to NOTHING. It is set when the caller is the
	// platform operator scoped INTO a tenant whose operator-visibility
	// restriction is in force. A denied principal has no drift row here, so it
	// lists no device, no sha and no verdict — and the total is zero, because a
	// count of a tenant's drifted devices is itself a disclosure.
	Deny bool

	// ExcludeTenants are tenant ids whose rows must be filtered OUT of a
	// cross-tenant (Global) view. It is normally empty; it is non-empty only for
	// the platform operator while some tenant is restricted.
	ExcludeTenants []string
}

// Admits reports whether this principal may see rows owned by `owner`. It is the
// ONE read rule this package has, and it is default-closed: the compliance
// restriction first, then the tenant boundary. Both store backends ask it, so
// the answer cannot differ between the file and Postgres deployments.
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

// hiddenTenants is Admits in the form a SQL backend can use: the normalized
// tenant ids the Global view must not return. Always non-nil, so it encodes as
// an empty text[] rather than NULL.
func (p Principal) hiddenTenants() []string {
	out := make([]string, 0, len(p.ExcludeTenants))
	for _, id := range p.ExcludeTenants {
		if n := NormTenant(id); n != "" {
			out = append(out, n)
		}
	}
	return out
}

// Deps are the injected collaborators (§5). Every field is REQUIRED unless its
// comment says otherwise.
type Deps struct {
	// Now is the clock (tests pin it). Required.
	Now func() time.Time
	// Store is the drift-state register. Required.
	Store StateStore
	// Publish is the bus transport — the SAME Vector bus-bridge produce path
	// every other Go producer uses. Required for emission; nil disables the bus
	// signal (the badge still works).
	Publish func(ctx context.Context, topic string, recs []Record) (int, error)
	// Spool is the local durable fallback for a batch the bounded retry could
	// not place. Optional: nil means the ladder ends at the producer's retry and
	// an exhausted batch is counted as lost, loudly (§10).
	Spool func(tenant string, recs []Record, cause error) error
	// Versions reads the caller's config versions (the ConfigSource + the badge's
	// golden/sha fields). Required.
	Versions configstore.Store
	// Open unseals one stored version. Required for the hardening ConfigSource.
	Open func(v configstore.Version) (string, error)
	// Devices lists ONE tenant's devices, for the bulk list's device_name.
	// Optional: nil renders an empty name rather than failing the list.
	Devices func(tenant string) []DeviceRef
	// Metrics is the Prometheus surface. Optional.
	Metrics *Metrics
	// Authz resolves the caller for the HTTP surface. Required.
	Authz func(w http.ResponseWriter, r *http.Request, gate Gate) (Principal, bool)
	// WriteJSON / WriteError are the platform's response writers. Required.
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	// LogWarn / LogError are the structured loggers (§10). Required.
	LogWarn  func(msg string, fields map[string]any)
	LogError func(msg string, fields map[string]any)
	// Scrub sanitizes an untrusted string before it reaches a log or a stored
	// error (§8 log hygiene). Required.
	Scrub func(string) string

	// Observed keeps the sealed observed configuration of a drifted device for
	// the diff view. Optional: nil records the verdict without a diff.
	Observed ObservedBlobs
	// AuditVerdict records a sync verdict TRANSITION (owner decision
	// 2026-12-02 (4)). Optional.
	AuditVerdict func(tenant, deviceID, action string, detail map[string]any)
	// SyncMetrics counts checks and skips. Optional.
	SyncMetrics *SyncMetrics
	// Checking reports whether a sync check of a device is in flight, for the
	// bulk list's `checking`. Optional.
	Checking func(deviceID string) bool
	// LogInfo records a notable, non-failing event (a verdict transition).
	// Optional.
	LogInfo func(msg string, fields map[string]any)
}

func (d Deps) validate() error {
	missing := make([]string, 0, 6)
	check := func(name string, ok bool) {
		if !ok {
			missing = append(missing, name)
		}
	}
	check("Now", d.Now != nil)
	check("Store", d.Store != nil)
	check("Versions", d.Versions != nil)
	check("Open", d.Open != nil)
	check("Authz", d.Authz != nil)
	check("WriteJSON", d.WriteJSON != nil)
	check("WriteError", d.WriteError != nil)
	check("LogWarn", d.LogWarn != nil)
	check("LogError", d.LogError != nil)
	check("Scrub", d.Scrub != nil)
	if len(missing) > 0 {
		return fmt.Errorf("configdrift: Deps missing required fields: %s", strings.Join(missing, ", "))
	}
	return nil
}

// Evaluator computes drift verdicts, stores them and emits the bus signal.
type Evaluator struct {
	deps     Deps
	producer *secbus.Producer
	touches  touchBuffer
	// own records Correlix's own device sessions (sync checks and backups) so
	// the change hints they cause are not turned into more pulls (ownsessions.go).
	own ownSessions
}

// New builds an Evaluator, failing CLOSED on an incomplete Deps.
func New(d Deps) (*Evaluator, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	e := &Evaluator{deps: d}
	if d.Publish != nil {
		// The retry ladder (bounded attempts, exponential backoff with FULL
		// jitter, idempotent native ids, drop-to-error) lives in internal/secbus
		// and is REUSED here — it is deliberately not re-implemented.
		p, err := secbus.NewProducer(secbus.PublisherFunc(
			func(ctx context.Context, topic string, recs []secbus.Record) (int, error) {
				out := make([]Record, 0, len(recs))
				for _, r := range recs {
					out = append(out, Record{Key: r.Key, Value: r.Value})
				}
				return d.Publish(ctx, topic, out)
			}))
		if err != nil {
			return nil, err
		}
		e.producer = p
	}
	return e, nil
}

// Metrics exposes the counter set for the /metrics writer.
func (e *Evaluator) Metrics() *Metrics {
	if e == nil {
		return nil
	}
	return e.deps.Metrics
}

// Observe is the configstore.DriftObserver: it is called after every successful
// capture with the current, previous and golden PLAINTEXT in memory. It writes
// the SYNC verdict (golden comparison only) and returns the TIMELINE verdict
// configstore stamps onto the version row.
//
// The text handed in is used ONLY to count the diff and, for a drifted device,
// to keep the ONE sealed observed copy the diff view reads. Nothing here logs it
// or puts it on the bus.
func (e *Evaluator) Observe(ctx context.Context, ev configstore.CaptureEvent) configstore.DriftVerdict {
	// A backup capture is one of our own sessions on the device: the config
	// trap and controller login it causes must not schedule another pull.
	if !ev.CapturedAt.IsZero() {
		e.own.note(stateKey{NormTenant(ev.Tenant), ev.Device.ID}, ev.CapturedAt.Add(-time.Minute), ev.CapturedAt)
	}
	timeline, added, removed := e.classify(ev)
	// The automatic baseline's capture is in_sync, but a change since the
	// previous capture is still a change (see the header).
	changedSincePrevious := ev.BaselineSet && ev.HasPrevious && ev.PreviousSHA != ev.SHA

	v := e.syncVerdictOf(ev, timeline, added, removed)
	e.record(ctx, v)

	// The `changed` ConfigDrift signal fires whenever the configuration moved
	// since the previous capture: the correlation engine reads it as a change
	// cause, whatever the golden comparison says. in_sync is the steady state of
	// a healthy fleet and is never emitted.
	if timeline == StateChanged || changedSincePrevious {
		e.emit(ctx, Finding(ev, StateChanged, added, removed, e.deps.Now()))
	}
	return configstore.DriftVerdict{State: timeline, Added: added, Removed: removed}
}

// syncVerdictOf turns one capture into the SYNC verdict (golden comparison only).
func (e *Evaluator) syncVerdictOf(ev configstore.CaptureEvent, timeline string, added, removed int) verdict {
	trigger := ev.Trigger
	if trigger == "" {
		trigger = TriggerBackup
	}
	v := verdict{
		Tenant: ev.Tenant, Device: ev.Device, Vendor: ev.Vendor,
		Method: MethodBackup, Trigger: trigger, At: ev.CapturedAt,
		Capture: true, LastSHA: ev.SHA, LastCapture: ev.CapturedAt,
		ConfigMoved: (ev.HasPrevious && ev.PreviousSHA != ev.SHA && !configstore.Equivalent(ev.Previous, ev.Current)) ||
			(!ev.HasPrevious && !ev.BaselineSet),
	}
	// A timeline change's counts ride on the row (the assistant's change
	// history reads them with changed_at); a drift's counts are against golden.
	moved := 0
	if timeline == StateChanged || ev.BaselineSet {
		moved = 1
	}
	switch {
	case ev.BaselineSet:
		v.State, v.GoldenSHA = StateInSync, ev.SHA
		v.Added, v.Removed = added*moved, removed*moved
	case ev.GoldenUnreadable:
		v.State, v.Reason, v.GoldenSHA = StateUnknown, ReasonGoldenUnreadable, ev.GoldenSHA
	case !ev.HasGolden:
		v.State = StateNoBaseline
		v.Added, v.Removed = added, removed
	case ev.GoldenSHA == ev.SHA || configstore.Equivalent(ev.Golden, ev.Current):
		v.State, v.GoldenSHA = StateInSync, ev.GoldenSHA
		v.Added, v.Removed = added*moved, removed*moved
	default:
		res := configstore.Diff(ev.Vendor, ev.Golden, ev.Current)
		v.State, v.GoldenSHA = StateDrifted, ev.GoldenSHA
		v.Added, v.Removed = res.Added, res.Removed
		v.ObservedSHA, v.Observed = ev.SHA, ev.Current
	}
	return v
}

// classify runs the TIMELINE state machine and counts the diff summary.
func (e *Evaluator) classify(ev configstore.CaptureEvent) (state string, added, removed int) {
	switch {
	case ev.BaselineSet:
		// This capture IS the (new, automatic) baseline. The counts are the
		// change since the previous capture, if there was one and it differs;
		// zero for a device's first capture, which is not a change from anything.
		if ev.HasPrevious && ev.PreviousSHA != ev.SHA {
			res := configstore.Diff(ev.Vendor, ev.Previous, ev.Current)
			return StateInSync, res.Added, res.Removed
		}
		return StateInSync, 0, 0
	case ev.HasGolden && ev.GoldenSHA != ev.SHA && !configstore.Equivalent(ev.Golden, ev.Current):
		res := configstore.Diff(ev.Vendor, ev.Golden, ev.Current)
		return StateDrifted, res.Added, res.Removed
	case ev.HasPrevious && ev.PreviousSHA != ev.SHA && !configstore.Equivalent(ev.Previous, ev.Current):
		res := configstore.Diff(ev.Vendor, ev.Previous, ev.Current)
		return StateChanged, res.Added, res.Removed
	case ev.HasPrevious:
		// Identical to the previous capture, and either no golden is set or the
		// golden matches too.
		return StateInSync, 0, 0
	default:
		// The FIRST capture of a device with no baseline set by it. On the
		// timeline it is a change from nothing.
		res := configstore.Diff(ev.Vendor, "", ev.Current)
		return StateChanged, res.Added, res.Removed
	}
}

// OnFailure is the configstore.FailureObserver: a capture that could not be
// taken flips the sync verdict to `unknown` with the reason. It NEVER leaves the
// last green verdict standing — an unreachable device is not a compliant one.
func (e *Evaluator) OnFailure(ctx context.Context, f configstore.CaptureFailure) {
	trigger := f.Trigger
	if trigger == "" {
		trigger = TriggerBackup
	}
	e.record(ctx, verdict{
		Tenant: f.Tenant, Device: f.Device, State: StateUnknown, Reason: f.Reason,
		Method: MethodBackup, Trigger: trigger, At: f.At,
	})
}

// ── the ConfigDrift bus event ───────────────────────────────────────────────

// Finding builds the normalized secfindings.Finding for one drift verdict. It is
// PURE and exported so the bus-event test can assert its shape — in particular
// that NO configuration text appears anywhere in it.
func Finding(ev configstore.CaptureEvent, state string, added, removed int, at time.Time) secfindings.Finding {
	return finding(ev.Device, ev.Tenant, ev.SHA, "config-version", state, added, removed, at)
}

// finding builds the normalized finding. sha is the fingerprint of the
// configuration the verdict is about; kind names where its sealed copy lives:
// "config-version" (a stored backup version) or "config-observed" (the ONE
// observed copy a sync check keeps for a drifted device).
func finding(dev configstore.Device, tenant, sha, kind, state string, added, removed int, at time.Time) secfindings.Finding {
	severity, status := secfindings.SeverityMedium, secfindings.StatusWarning
	observed := fmt.Sprintf("running configuration changed since the previous capture (+%d/-%d lines)", added, removed)
	intended := "running configuration unchanged since the previous capture"
	if state == StateDrifted {
		severity, status = secfindings.SeverityHigh, secfindings.StatusFail
		observed = fmt.Sprintf("running configuration differs from the golden baseline (+%d/-%d lines)", added, removed)
		intended = "running configuration matches the golden baseline"
	}
	return secfindings.Finding{
		// The id is deterministic (device + version + state), so a redelivery of
		// the same verdict dedups downstream instead of double-counting.
		ID:            "cfgdrift:" + dev.ID + ":" + sha + ":" + state,
		TenantID:      NormTenant(tenant),
		Source:        SourceConfigDrift,
		ScanID:        sha,
		Time:          at.UTC(),
		EvidenceClass: secfindings.EvidencePosture,
		Status:        status.String(),
		StatusID:      status,
		ControlID:     ControlID,
		// The diff SUMMARY rides in the control title, which secbus carries into
		// the wire attrs. Counts only — never a changed line's text.
		ControlTitle: fmt.Sprintf("Device configuration drift (+%d/-%d lines)", added, removed),
		Category:     ControlCategory,
		Severity:     severity,
		Resource: secfindings.Resource{
			DeviceID:   dev.ID,
			DeviceName: dev.Name,
			Address:    dev.Address,
			Kind:       secfindings.KindNetworkDevice,
			Platform:   dev.Platform(),
		}.ResolvePlatform(), // T9: the registry-resolved profile id rides along
		Observed:    observed,
		Intended:    intended,
		Detail:      observed,
		Remediation: "review the configuration diff and either restore the baseline or promote the current version to golden",
		EvidenceRef: &secfindings.EvidenceRef{
			// BY REFERENCE (§5c): the locator names WHERE the sealed version
			// lives, so an auditor can replay the verdict; the config itself
			// never leaves the sealed store.
			Locator:        kind + ":" + dev.ID + "#" + sha,
			Kind:           kind,
			RulesetVersion: RulesetVersion,
			Digest:         sha,
		},
		RawRuleID: "config-drift/" + state,
	}
}

// emit produces a ConfigDrift finding onto netops.security through the shared
// secbus producer, falling back to the injected durable spool when the bounded
// retry is exhausted. `lost` moves ONLY when neither the bus nor the spool
// accepted the record (the 189 persist contract).
func (e *Evaluator) emit(ctx context.Context, f secfindings.Finding) {
	if e.producer == nil {
		return
	}
	deviceID := f.Resource.DeviceID
	n, err := e.producer.Publish(ctx, []secfindings.Finding{f})
	if err == nil {
		e.deps.Metrics.AddEmitted(n)
		return
	}
	e.deps.Metrics.AddEmitFailure(1)
	if e.deps.Spool == nil {
		e.deps.Metrics.AddLost(1)
		e.deps.LogError("config drift evidence lost — no durable copy anywhere", map[string]any{
			"device": deviceID, "error": e.deps.Scrub(err.Error())})
		return
	}
	rec, cerr := busRecord(f)
	if cerr != nil {
		e.deps.Metrics.AddLost(1)
		e.deps.LogError("config drift evidence could not be encoded for the spool", map[string]any{
			"device": deviceID, "error": e.deps.Scrub(cerr.Error())})
		return
	}
	if serr := e.deps.Spool(f.TenantID, []Record{rec}, err); serr != nil {
		e.deps.Metrics.AddLost(1)
		e.deps.LogError("config drift evidence lost — bus and spool both refused it", map[string]any{
			"device": deviceID, "error": e.deps.Scrub(serr.Error())})
		return
	}
	e.deps.Metrics.AddSpooled(1)
}

// busRecord renders a finding as the bus record the spool preserves. It goes
// through the SAME secbus.FromFinding conversion the producer uses, so a spooled
// record is byte-identical to the one that would have been published.
func busRecord(f secfindings.Finding) (Record, error) {
	evt, err := secbus.FromFinding(f)
	if err != nil {
		return Record{}, err
	}
	return Record{Key: evt.TenantID, Value: evt}, nil
}

// ErrNoConfig is the ConfigSource's "no capture on file" signal (it is reported
// as ok=false, never as an error, so the hardening engine's fail-closed
// Unknown path is the one that runs).
var ErrNoConfig = errors.New("no configuration on file for this device")
