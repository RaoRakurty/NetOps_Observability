// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package seclane is the SECURITY EVIDENCE PRODUCER runtime (Project 3,
// P3-EMIT). It is the wiring that turns the four inert security packages —
// internal/secbus (T2), internal/advisory (T3), internal/hardening (T5) and
// internal/threatlane (T6), all built, gate-clean and until now emitting
// nothing — into a live, per-tenant, bounded background lane that publishes
// secfindings.Finding objects onto the security topics — since owner decision
// D2 (2026-11-11) only finding TRANSITIONS (appear / change / clear) on
// netops.security, the engine's lane, and the verdicts a scan merely
// re-confirmed on netops.security.audit, which only the router reads (see
// episodes.go). The router persists both into netops-secfindings-<seg>-*
// (SECURITY_FINDINGS_STORE_DECISION 2026-08-28), and T2b grounds the
// transitions in the correlation engine with ZERO security-specific code.
//
// ── REMOVAL RULE (the removable-module constraint) ──────────────────────────
// The security PRODUCER stays REMOVABLE. Exactly four units in the compiled
// tree depend on internal/{secbus,hardening,threatlane,advisory}:
//
//  1. THIS PACKAGE (internal/seclane) — the producer runtime
//  2. secapi/rules.go               — the catalog the read API serves
//  3. internal/configdrift          — the config-drift producer: it emits its
//     verdict as a secfindings.Finding through internal/secbus and adapts the
//     sealed config store to internal/hardening's ConfigSource
//  4. enterprise/dialects           — the COMMERCIAL hardening dialects beyond
//     the core one (the `security_dialects` entitlement). It plugs in as DATA
//     through hardening.DialectPack and reaches this package only as
//     Deps.Dialects, which the assembly layer fills in. Core never imports it
//
// To remove the security producer feature entirely:
//
//	rm -r internal/seclane internal/secbus internal/hardening \
//	      internal/threatlane internal/advisory internal/configdrift \
//	      enterprise/dialects
//	rm secapi/rules.go secapi/rules_test.go
//	rm security_lane_isolation_test.go seclane_restriction_test.go \
//	   security_lane_removability_test.go
//	delete every main.go line between a `SECURITY-LANE-BEGIN` marker and its
//	matching `SECURITY-LANE-END` (the import, the server field, the worker start,
//	the route registration, the metrics write, and the
//	securityLaneDeps/registerSecurityLaneRoutes wiring — the enterprise/dialects
//	import and the Deps.Dialects line sit INSIDE those blocks, so they go with it)
//
// enterprise/dialects is ALSO removable on its own, and that is the LICENSING
// boundary rather than the feature one: delete src/backend/enterprise and the
// two ENTERPRISE-ASSEMBLY-marked lines that name it, and the lane keeps running
// on the Apache-2.0 core dialect, reporting every other platform NotApplicable.
//
// internal/configdrift is deliberately NOT inside those markers — it is wired to
// FEATURE_CONFIG_BACKUP, not FEATURE_SECURITY_LANE — so its removal is a named
// step of its own: drop main.go's configdrift import, the s.configDrift field,
// the drift construction inside buildConfigBackup (leave OnCapture/OnFailure
// unset and call configstore.NewAPI(mgr, nil) — all three seams are already
// nil-safe), the /api/config/drift route, configDriftStore/configDriftAuthz and
// configHardeningSource; then delete the drift cases from
// config_backup_isolation_test.go. Config BACKUP itself (capture, versioning,
// diff, retention) keeps working: only the security/RCA consumption goes.
//
// …and `go build ./...` is green again. internal/secfindings deliberately STAYS:
// it is the finding MODEL the secapi READ API serves, not producer code.
// security_lane_removability_test.go (package backend, importing nothing
// security-specific so it survives its own recipe) enforces both halves —
// the import allowlist and the marker discipline — mechanically.
//
// ── DESIGN ──────────────────────────────────────────────────────────────────
//   - §5 / §4: every external dependency is INJECTED through Deps. This package
//     opens no socket, reads no env var and holds no ambient authority; it is
//     unit-testable end to end with no OpenSearch, ClickHouse, bus or tenant
//     store present.
//   - §3a: a run is scoped to ONE tenant from the tenant repo. Findings are
//     stamped with that tenant from the DEVICE / telemetry record (never a
//     request body), the bus record's partition KEY is the tenant id — the same
//     keying syslog and flows use, so the engine's tenant-keyed partition
//     assignment holds — and rule enablement is read per tenant, so tenant B's
//     disabled rule can never change what tenant A assesses.
//   - §9: bounded ticker with full jitter, TryLock so runs never overlap, a
//     bounded manual-trigger queue, a per-run findings cap with a truncation
//     counter, and retry-with-backoff+jitter (secbus.Producer) into a
//     dead-letter ladder.
//   - §10: no silent failure. A batch that exhausts its retries is DEAD-LETTERED
//     onto netops.deadletter, then to a local spool; only if BOTH also fail does
//     `lost_total` move — `lost` is reserved for evidence with no durable copy
//     anywhere (the 189 persist contract).
//   - §5g honesty: an unassessable check emits an UNASSESSED verdict
//     (StatusUnknown), never a Pass. Config capture (P3-CFG) now EXISTS: the
//     integrator supplies Deps.ConfigSource from internal/configdrift's
//     HardeningSource (main.go's configHardeningSource), so a device with a
//     sealed backup is assessed against its real running-config. The empty
//     source remains the honest DEFAULT, not a fallback that guesses: with
//     FEATURE_CONFIG_BACKUP off — or for a device that has never been captured —
//     Deps.ConfigSource is nil / yields nothing and every §5e rule reports
//     "running-config unavailable — control not assessed (fail-closed)". That is
//     deliberate: a clean security page must never be the same shape as an unrun
//     one.
package seclane

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/advisory"
	"netops/backend/internal/flownames"
	"netops/backend/internal/hardening"
	"netops/backend/internal/secbus"
	"netops/backend/internal/secfindings"
	"netops/backend/internal/threatlane"
	"netops/backend/internal/vuln"
	"netops/backend/secapi"
)

// ── configuration contract (the integrator reads the env; this package does not) ──

const (
	// EnvFeatureFlag gates the whole lane. Default FALSE: the producer never
	// runs unasked, and with the flag off NOTHING is constructed or routed.
	EnvFeatureFlag = "FEATURE_SECURITY_LANE"
	// EnvScanInterval is the bounded scan cadence (a Go duration).
	EnvScanInterval = "SECURITY_SCAN_INTERVAL"
	// EnvMaxFindings caps how many findings ONE tenant's run may emit.
	EnvMaxFindings = "SECURITY_MAX_FINDINGS_PER_TENANT"
	// EnvDeadLetterFile is the local durable spool, used only when the bus
	// dead-letter topic is itself unreachable.
	EnvDeadLetterFile = "SECURITY_DEADLETTER_FILE"
	// EnvWatermarkFile is the durable per-tenant DETECTION HIGH-WATER MARK: the
	// end of the last threat window that was actually assessed. It is what lets
	// the next pass start where the last one stopped instead of re-deriving
	// [now-interval, now] and leaving the difference unread.
	EnvWatermarkFile = "SECURITY_WATERMARK_FILE"
)

const (
	// DefaultScanInterval is the shipped cadence for EnvScanInterval.
	DefaultScanInterval = 15 * time.Minute
	// DefaultMaxFindings is the shipped per-tenant per-run emission cap.
	DefaultMaxFindings = 5000
	// DefaultDeadLetterFile is the shipped local spool path.
	DefaultDeadLetterFile = "/data/security_deadletter.jsonl"
	// DefaultWatermarkFile is the shipped detection high-water-mark path.
	DefaultWatermarkFile = "/data/security_watermarks.json"

	// scanJitterFrac is the ±fraction of full jitter applied to every interval,
	// so N replicas never scan in lockstep (§9).
	scanJitterFrac = 0.10
	// emitBatch bounds one bus-bridge POST (§9 bounded IO).
	emitBatch = 500
	// LogScanMax bounds one syslog window read per tenant.
	LogScanMax = 2000
	// FlowScanMax bounds one ClickHouse flow read per tenant.
	FlowScanMax = 20000
	// scanQueueDepth bounds the manual-trigger queue.
	scanQueueDepth = 8
	// statusErrorsMax bounds the errors carried on a status row.
	statusErrorsMax = 8
	// DeadLetterMaxBytes bounds the local spool file.
	DeadLetterMaxBytes = 64 << 20
	// maxLookbackIntervals bounds a CATCH-UP detection window, in multiples of
	// the configured interval. A pass that resumes from a stale high-water mark
	// reads from that mark forward, but never further back than this: a lane
	// that was down for a week must not open a week-wide read across every
	// tenant's syslog and flow tables on its first tick back (§9 bounded IO).
	// When the clamp bites, the uncovered stretch is reported as an UNASSESSED
	// verdict rather than passed over in silence (§10).
	maxLookbackIntervals = 4
)

// Scan outcomes — the closed `outcome` label vocabulary (bounded cardinality).
const (
	OutcomeOK      = "ok"      // every lane assessed, everything emitted
	OutcomePartial = "partial" // emitted, but a lane, a batch or the cap degraded it
	OutcomeError   = "error"   // nothing could be emitted
	OutcomeSkipped = "skipped" // a run was already in flight for the tenant
)

// evidenceClasses is the closed class vocabulary the emitted-findings counter
// labels on.
var evidenceClasses = []string{
	secfindings.EvidencePosture, secfindings.EvidenceExposure, secfindings.EvidenceSignal,
}

// DeadLetterTopic is the shared dead-letter lane (vector-router consumes it into
// netops-deadletter-*).
const DeadLetterTopic = "netops.deadletter"

// ── injected collaborators ──────────────────────────────────────────────────

// Device is the minimal device projection the lane assesses. It is this
// package's OWN type (the hardening/threatlane precedent) so the producer never
// depends on the core inventory model — §4 plugin isolation, and the reason
// deleting this package touches nothing else.
type Device struct {
	ID      string
	Name    string
	Address string
	Vendor  string
	OS      string
	// OSVersion is the inventory row's explicit software-version leaf — the
	// second source ParseSoftware consults when OS carries no version
	// (tracker 231). Empty on a device that never reported one.
	OSVersion string
	Model     string
	TenantID  string // the owning tenant, from the inventory row (§3a)
}

// Platform renders the free-form platform token the hardening and advisory
// vendor normalizers read.
func (d Device) Platform() string {
	return strings.TrimSpace(strings.Join(strings.Fields(d.Vendor+" "+d.OS+" "+d.Model), " "))
}

// Record is one bus record from the lane's point of view: a partition Key and a
// JSON-serializable Value. It mirrors secbus.Record WITHOUT making the
// integrator import a security package — the wiring layer adapts
// []seclane.Record → its own transport type in one loop, which is what keeps
// main.go's only security import this package.
type Record struct {
	Key   string
	Value any
}

// SeamRow is one active seam as the exposure evaluator needs it: which device
// it lands on, which interface faces it, and its canonical type.
type SeamRow struct {
	SeamID    string
	SeamType  string
	OnPrem    string // the device id/name/address the seam attaches to
	Interface string
}

// Deps are the lane's injected collaborators (§5 interfaces for all external
// dependencies). Every field is REQUIRED unless its comment says otherwise; New
// refuses a Deps that cannot produce, rather than running a lane that silently
// emits nothing.
type Deps struct {
	// Now is the clock (tests pin it). Required.
	Now func() time.Time
	// Tenants lists the tenant ids to scan, in a stable order. Required.
	Tenants func() []string
	// Devices returns ONE tenant's own devices. Required (§3a: the caller
	// applies the tenant filter; this package never widens it).
	Devices func(tenant string) []Device
	// UntaggedClaims returns the device identities (keys = id/name, addrs =
	// management address) the tenant may use to claim an UNTAGGED syslog
	// document: its own identities that NO other owner also holds (tracker 370
	// — a name or address two owners share is ambiguous and claims nothing).
	// The device-log source intersects it with the scanned devices. Optional:
	// nil claims nothing (default-closed), so the log lane reads only documents
	// stamped with the tenant.
	UntaggedClaims func(tenant string) (keys, addrs []string)
	// RuleStates returns the tenant's stored rule enable/disable overrides.
	// Required — a failure here fails the run CLOSED (assessing under an unknown
	// enablement set would run rules a tenant disabled).
	RuleStates func(ctx context.Context, tenant string) (map[string]bool, error)
	// Publish is the bus transport. Required.
	Publish func(ctx context.Context, topic string, recs []Record) (int, error)
	// Search is the OpenSearch client used by the device-log source. Required.
	Search func(method, path string, body any) (*http.Response, error)
	// CHQuery is the tenant-scoped ClickHouse reader used by the flow source
	// (scope → the DB row policies). Required.
	CHQuery func(ctx context.Context, scope, sql string) ([]map[string]any, error)
	// PlatformAddrs returns Correlix's OWN sender addresses — the appliance's
	// collectors and pollers (CX_PLATFORM_ADDRESSES, the address devices see
	// after NAT) and its probers (PATH_GRAPH_VANTAGE_ADDRESSES); the same
	// configuration the flows views read (internal/flownames, tracker 387 PR 13).
	// The flow detections never read a flow with a platform address at EITHER
	// end (traffic_class=platform_monitoring): Correlix's own SNMP sweep, polls,
	// NETCONF sessions and probes, and the replies, syslog, traps and flow export
	// the devices send back to it, are the platform working, not a scan, a beacon
	// or an exfiltration (tracker 494: on the lab they were every flow-scan-fanout
	// finding for a week). Optional: nil, or an empty set, exempts nothing.
	PlatformAddrs func() flownames.PlatformAddrs
	// Seams returns the tenant's ACTIVE seam inventory. Required; an error means
	// the seam model is unreadable and exposure verdicts fail closed.
	Seams func(ctx context.Context, tenant string) ([]SeamRow, error)
	// Advisory is the vendor-advisory provider. Optional: nil (and no
	// AdvisoryFeed) disables the advisory lane entirely. Tests inject a mock;
	// production leaves it nil and passes AdvisoryFeed instead, so the
	// integrator never imports internal/advisory.
	Advisory advisory.VendorAdvisoryProvider
	// AdvisoryFeed is the platform's offline CSV advisory feed. When Advisory is
	// nil and this is not, the lane wraps it in the OFFLINE provider — the
	// credential-free, air-gap-canonical path (§5g).
	AdvisoryFeed *vuln.Feed
	// ParseSoftware splits a device's software identity into the (product,
	// version) pair the advisory query needs. It takes BOTH strings the device
	// row can carry — the OS/sysDescr text and the row's explicit os_version
	// leaf (tracker 231) — because a device whose row was authored by hand or
	// by an importer carries a product label with no version in OS, and the
	// version arrives separately from whatever transport could reach it.
	// Optional: nil uses a conservative two-token split. Production binds the
	// platform's vendor-profile resolver, collectors.ResolveDeviceOS.
	ParseSoftware func(vendor, osStr, osVersion string) (product, version string)
	// ConfigSource yields device running-configs. Optional: nil means "config
	// capture is not built", and every hardening rule reports UNASSESSED.
	ConfigSource hardening.ConfigSource
	// LICENCE-BEGIN
	// DialectAllowed gates which hardening vendor dialects this deployment may
	// evaluate. Optional: nil allows every dialect, which is what every test and
	// every build without the licence wiring gets. The lane knows nothing about
	// licensing — it just forwards this to the engine, which reports an
	// unlicensed dialect honestly rather than skipping the device.
	DialectAllowed func(hardening.Vendor) bool
	// Dialects are the hardening DIALECT PACKS this deployment evaluates beyond
	// the core one. Optional: nil means the core dialect only, which is what an
	// Apache-2.0-only build (enterprise/ deleted) runs — every other platform is
	// then reported NotApplicable, never a false Pass. The lane knows nothing
	// about where a pack comes from; the assembly layer supplies them.
	Dialects []hardening.DialectPack
	// LICENCE-END

	// Authz resolves the caller for the HTTP surface. Required.
	Authz func(w http.ResponseWriter, r *http.Request, gate secapi.Gate) (secapi.Principal, bool)
	// Audit records an accepted control-plane write. Optional.
	Audit func(r *http.Request, tenant, action string, detail map[string]any)
	// WriteJSON / WriteError are the platform's response writers. Required.
	WriteJSON  func(w http.ResponseWriter, status int, body any)
	WriteError func(w http.ResponseWriter, status int, err error)
	// LogWarn / LogError are the structured loggers (§10). Required.
	LogWarn  func(msg string, fields map[string]any)
	LogError func(msg string, fields map[string]any)
	// Spool is the local durable dead-letter fallback. Optional: nil means the
	// ladder ends at the dead-letter topic.
	Spool func(tenant string, recs []Record, cause error) error
	// Watermarks persists the per-tenant DETECTION HIGH-WATER MARK across
	// restarts. Optional: nil means the lane cannot remember where the last
	// pass stopped, and it SAYS SO — the first pass for each tenant then emits
	// an UNASSESSED detection verdict instead of quietly starting at
	// now-interval as if nothing had been missed.
	Watermarks Watermarks
	// Episodes persists per-tenant finding-episode state (findings-on-change,
	// episodes.go) across restarts. Optional: nil uses an in-process store and
	// the lane SAYS SO at construction — a restart then re-seeds every tenant
	// from the findings store (silently, no burst), which is correct but loses
	// observed first-seen times and any change that landed during the restart.
	Episodes EpisodeStore
	// EmitClears publishes `<kind>_clear` recovery events when an episode
	// closes. Default false until the engine registers the security clear
	// kinds (see EnvEmitClears); a closed episode is withheld, not forgotten.
	EmitClears bool
	// Scrub sanitizes an untrusted string before it reaches a log or a status
	// row (§8 log hygiene). Required.
	Scrub func(string) string
	// TenantSeg renders a tenant id as the storage/metric segment token.
	// Required (it must match the ingest derivation exactly).
	TenantSeg func(tenant string) string

	// Interval is the bounded scan cadence; <= 0 falls back to
	// DefaultScanInterval.
	Interval time.Duration
	// MaxFindings caps one tenant's per-run emission; <= 0 falls back to
	// DefaultMaxFindings.
	MaxFindings int
	// GlobalTenant is the platform tenant id, which is never scanned (a finding
	// with no owning tenant has no one to attribute it to).
	GlobalTenant string
}

func (d Deps) validate() error {
	missing := make([]string, 0, 4)
	check := func(name string, ok bool) {
		if !ok {
			missing = append(missing, name)
		}
	}
	check("Now", d.Now != nil)
	check("Tenants", d.Tenants != nil)
	check("Devices", d.Devices != nil)
	check("RuleStates", d.RuleStates != nil)
	check("Publish", d.Publish != nil)
	check("Search", d.Search != nil)
	check("CHQuery", d.CHQuery != nil)
	check("Seams", d.Seams != nil)
	check("Authz", d.Authz != nil)
	check("WriteJSON", d.WriteJSON != nil)
	check("WriteError", d.WriteError != nil)
	check("LogWarn", d.LogWarn != nil)
	check("LogError", d.LogError != nil)
	check("Scrub", d.Scrub != nil)
	check("TenantSeg", d.TenantSeg != nil)
	if len(missing) > 0 {
		return fmt.Errorf("seclane: Deps missing required fields: %s", strings.Join(missing, ", "))
	}
	return nil
}

// ── the lane ────────────────────────────────────────────────────────────────

var (
	// ErrScanInFlight is the 429 condition: a scan for this tenant is already
	// queued or running (or the bounded queue is full).
	ErrScanInFlight = errors.New("a security scan is already queued or running for this tenant")
	// ErrScanNoTenant is the 400 condition: a cross-tenant caller must scope
	// into a tenant before triggering a scan.
	ErrScanNoTenant = errors.New("scope into a tenant before triggering a security scan")
	// ErrScanRestricted is the 403 condition: the platform operator has scoped
	// into a tenant whose operator-visibility restriction is in force. Refusing
	// tells the operator nothing it does not already own — it configured the
	// restriction — and there is no honest empty answer to a write.
	ErrScanRestricted = errors.New("this tenant's operator-visibility restriction is in force; a scan cannot be triggered on its behalf")
)

// Lane is the per-tenant security evidence producer.
type Lane struct {
	deps     Deps
	producer *secbus.Producer // netops.security — transitions, the engine's lane
	audit    *secbus.Producer // netops.security.audit — re-confirmed verdicts, router only
	metrics  *Metrics

	// episodes is the per-tenant finding-episode store; tracks is its loaded,
	// in-memory view (episodes.go). Scans are serialized by passMu, so a track
	// is only ever touched by one pass; episodesMu guards the map itself.
	episodes   EpisodeStore
	episodesMu sync.Mutex
	tracks     map[string]*tenantTrack

	// passMu is the TryLock non-overlap guard: at most one pass at a time,
	// ticker or manual. A loser YIELDS (the running pass is doing the same work)
	// rather than queueing a redundant pass behind it.
	passMu sync.Mutex

	// inflight is the queued-or-running claim set the 429 reads.
	inflightMu sync.Mutex
	inflight   map[string]bool
	queue      chan string

	statusMu sync.Mutex
	status   map[string]ScanStatus

	// marks is the in-memory view of the per-tenant detection high-water mark,
	// seeded from Deps.Watermarks at construction and written through to it.
	marksMu sync.Mutex
	marks   map[string]time.Time

	interval    time.Duration
	maxLookback time.Duration
	maxFindings int
}

// New builds a Lane over the injected Deps. It fails CLOSED on an incomplete
// Deps rather than returning a lane that produces nothing.
func New(d Deps) (*Lane, error) {
	if err := d.validate(); err != nil {
		return nil, err
	}
	interval := d.Interval
	if interval <= 0 {
		interval = DefaultScanInterval
	}
	maxFindings := d.MaxFindings
	if maxFindings <= 0 {
		maxFindings = DefaultMaxFindings
	}
	pub := secbus.PublisherFunc(func(ctx context.Context, topic string, recs []secbus.Record) (int, error) {
		return d.Publish(ctx, topic, toRecords(recs))
	})
	prod, err := secbus.NewProducer(pub, secbus.WithRetry(4, 500*time.Millisecond, 10*time.Second))
	if err != nil {
		return nil, fmt.Errorf("seclane: %w", err)
	}
	audit, err := secbus.NewProducer(pub, secbus.WithRetry(4, 500*time.Millisecond, 10*time.Second),
		secbus.WithTopic(secbus.TopicSecurityAudit))
	if err != nil {
		return nil, fmt.Errorf("seclane: %w", err)
	}
	episodes := d.Episodes
	if episodes == nil {
		episodes = NewMemEpisodes()
		d.LogWarn("security finding-episode state is NOT persisted — a restart re-seeds every tenant from the findings store, losing observed first-seen times",
			map[string]any{"store": "memory"})
	}
	if d.PlatformAddrs == nil || d.PlatformAddrs().Empty() {
		// Said once, at construction: without it Correlix's own monitoring
		// traffic reads as scanning (tracker 494).
		d.LogWarn("no platform address is known: the flow detections will score Correlix's own monitoring traffic (polls, sweeps, probes and the devices' replies) like any other source — set CX_PLATFORM_ADDRESSES",
			map[string]any{"lane": laneThreatFlow})
	}
	if d.Advisory == nil && d.AdvisoryFeed != nil {
		d.Advisory = advisory.NewOfflineProvider(d.AdvisoryFeed)
	}
	// The high-water marks are loaded ONCE, here, and the lane refuses to start
	// if they cannot be read. Starting empty on an unreadable store would look
	// exactly like a first run and would silently discard every tenant's
	// resume point — the gap this state exists to close.
	marks := map[string]time.Time{}
	if d.Watermarks != nil {
		loaded, err := d.Watermarks.Load()
		if err != nil {
			return nil, fmt.Errorf("seclane: detection watermarks could not be read, and starting "+
				"without them would silently re-scan from now and leave the gap unassessed: %w", err)
		}
		for tenant, at := range loaded {
			marks[tenant] = at.UTC()
		}
	}
	return &Lane{
		deps:        d,
		producer:    prod,
		audit:       audit,
		episodes:    episodes,
		tracks:      map[string]*tenantTrack{},
		metrics:     NewMetrics(),
		inflight:    map[string]bool{},
		queue:       make(chan string, scanQueueDepth),
		status:      map[string]ScanStatus{},
		marks:       marks,
		interval:    interval,
		maxLookback: interval * maxLookbackIntervals,
		maxFindings: maxFindings,
	}, nil
}

// Metrics exposes the lane's Prometheus surface for the platform's /metrics.
func (l *Lane) Metrics() *Metrics { return l.metrics }

// Run drives the lane until ctx is cancelled: a jittered ticker pass over every
// tenant, plus the bounded manual-trigger queue. A pass failure is recorded and
// retried next tick — never a silent task death (§10).
func (l *Lane) Run(ctx context.Context) {
	timer := time.NewTimer(l.jittered())
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case tenant := <-l.queue:
			l.scanOne(ctx, tenant, "manual")
			l.release(tenant)
		case <-timer.C:
			l.ScanAll(ctx)
			timer.Reset(l.jittered())
		}
	}
}

// jittered applies full ± jitter to the configured interval.
func (l *Lane) jittered() time.Duration {
	return jitter(l.interval, scanJitterFrac)
}

// ScanAll runs one bounded pass over every tenant. TryLock: if a pass is already
// running the tick YIELDS rather than stacking a second one.
func (l *Lane) ScanAll(ctx context.Context) {
	if !l.passMu.TryLock() {
		l.deps.LogWarn("security scan tick skipped — a pass is still running", nil)
		return
	}
	defer l.passMu.Unlock()
	for _, tenant := range l.deps.Tenants() {
		if ctx.Err() != nil {
			return
		}
		if !l.claim(tenant) {
			l.noteSkipped(tenant, "ticker")
			continue
		}
		l.runScan(ctx, tenant, "ticker")
		l.release(tenant)
	}
}

// ScanTenant runs ONE tenant's scan under the non-overlap guard. Exported for
// the manual path and for tests; the caller owns the inflight claim.
func (l *Lane) ScanTenant(ctx context.Context, tenant, trigger string) {
	l.scanOne(ctx, tenant, trigger)
}

func (l *Lane) scanOne(ctx context.Context, tenant, trigger string) {
	if !l.passMu.TryLock() {
		l.noteSkipped(tenant, trigger)
		return
	}
	defer l.passMu.Unlock()
	l.runScan(ctx, tenant, trigger)
}

func (l *Lane) noteSkipped(tenant, trigger string) {
	seg := l.deps.TenantSeg(tenant)
	now := l.deps.Now()
	l.record(ScanStatus{TenantID: tenant, TenantSeg: seg, Outcome: OutcomeSkipped, Trigger: trigger, At: now})
	l.metrics.RecordRun(seg, OutcomeSkipped, now, 0)
}

// claim marks a tenant queued-or-running. It is the state the 429 reads.
func (l *Lane) claim(tenant string) bool {
	l.inflightMu.Lock()
	defer l.inflightMu.Unlock()
	if l.inflight[tenant] {
		return false
	}
	l.inflight[tenant] = true
	return true
}

func (l *Lane) release(tenant string) {
	l.inflightMu.Lock()
	defer l.inflightMu.Unlock()
	delete(l.inflight, tenant)
}

// Enqueue accepts a manual scan for one tenant. Bounded queue: an already
// queued-or-running tenant, or a full queue, is refused so a caller can never
// stack work (§9).
func (l *Lane) Enqueue(tenant string) error {
	if !l.claim(tenant) {
		return ErrScanInFlight
	}
	select {
	case l.queue <- tenant:
		return nil
	default:
		l.release(tenant)
		return ErrScanInFlight
	}
}

// ── status ──────────────────────────────────────────────────────────────────

// ScanStatus is one tenant's last-run summary, as the status endpoint serves it.
type ScanStatus struct {
	TenantID   string    `json:"tenant_id"`
	TenantSeg  string    `json:"tenant_seg"`
	ScanID     string    `json:"last_scan_id"`
	At         time.Time `json:"last_scan_at"`
	Outcome    string    `json:"outcome"`
	Trigger    string    `json:"trigger"` // ticker | manual
	DurationMS int64     `json:"duration_ms"`
	// Emitted counts the verdicts published to the findings store this run —
	// every scan's verdicts, on either security topic.
	Emitted int `json:"findings_emitted"`
	// Transitions counts what the correlation engine was told this run:
	// appear / change (and clear, when clears are on) records on netops.security.
	Transitions int `json:"transitions_emitted"`
	// Unchanged counts verdicts the run re-confirmed without change: stored for
	// audit, never re-sent to the engine.
	Unchanged int      `json:"unchanged_suppressed"`
	Truncated int      `json:"findings_truncated"`
	Devices   int      `json:"devices_assessed"`
	Errors    []string `json:"errors,omitempty"`
}

func (l *Lane) record(st ScanStatus) {
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	if prev, ok := l.status[st.TenantID]; ok && st.Outcome == OutcomeSkipped {
		// A skipped run must not erase the last REAL result — an operator would
		// read the blank row as "never scanned", which is a different claim.
		prev.Outcome = OutcomeSkipped
		prev.Trigger = st.Trigger
		l.status[st.TenantID] = prev
		return
	}
	l.status[st.TenantID] = st
}

// StatusFor returns the status rows a principal may see. It is the ONE place
// this lane's read rule lives, and it is default-closed.
//
// Two rules, in this order:
//
//  1. The OPERATOR-VISIBILITY restriction (compliance). Deny reads nothing at
//     all; an excluded tenant's row is invisible even to a cross-tenant
//     principal. A status row is derived from one tenant's estate and says how
//     many of its devices were assessed, how many security findings the pass
//     emitted about them and what went wrong, so it is the platform owner's to
//     see only while that tenant allows it. The restriction is applied to the
//     scoped path too, not only the cross one: the caller that resolves it never
//     populates ExcludeTenants for a scoped read, so checking both costs nothing
//     and cannot be forgotten.
//  2. §3a: own-only unless the caller is the cross-tenant platform admin — a
//     tenant must never learn that another tenant exists from a status page.
func (l *Lane) StatusFor(p secapi.Principal) []ScanStatus {
	if p.Deny {
		return []ScanStatus{}
	}
	l.statusMu.Lock()
	defer l.statusMu.Unlock()
	want := strings.ToLower(strings.TrimSpace(p.Tenant))
	out := make([]ScanStatus, 0, len(l.status))
	for id, st := range l.status {
		if p.Excluded(id) {
			continue
		}
		if !p.Cross && strings.ToLower(strings.TrimSpace(id)) != want {
			continue
		}
		out = append(out, st)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].TenantID < out[j].TenantID })
	return out
}

// ── one tenant's scan ───────────────────────────────────────────────────────

// runScan assesses ONE tenant across the three lanes and emits the result. It
// never returns an error: every degradation is recorded on the status row, in
// the metrics and in the log, because a producer that fails silently is exactly
// the failure mode this design exists to prevent (§10).
func (l *Lane) runScan(ctx context.Context, tenant, trigger string) {
	start := l.deps.Now()
	seg := l.deps.TenantSeg(tenant)
	scanID := ScanID(seg, start)
	st := ScanStatus{TenantID: tenant, TenantSeg: seg, ScanID: scanID, At: start, Trigger: trigger}

	addErr := func(what string, err error) {
		if err == nil {
			return
		}
		if len(st.Errors) < statusErrorsMax {
			st.Errors = append(st.Errors, what+": "+l.deps.Scrub(err.Error()))
		}
		l.deps.LogWarn("security lane degraded — the affected checks report UNASSESSED, never clear",
			map[string]any{"tenant_seg": seg, "scan_id": scanID, "lane": what, "err": err.Error()})
	}

	enabled, err := l.ruleEnablement(ctx, tenant)
	if err != nil {
		// Fail CLOSED on the control plane: assessing under an unknown
		// enablement set would either run rules the tenant disabled or hide ones
		// it enabled, and both are worse than an honest "not assessed".
		addErr("rule-state", err)
		st.Outcome = OutcomeError
		l.finish(&st, start)
		return
	}

	devices := l.deps.Devices(tenant)
	st.Devices = len(devices)

	// assessed records every source that ACTUALLY RAN this scan ("lane|entity",
	// or "lane|*" for a tenant-wide read). Only an episode whose source ran can
	// clear; anything else was not looked at (episodes.go, CLEAR).
	assessed := map[string]bool{}
	mark := func(lane string, entities ...string) {
		for _, e := range entities {
			if e = strings.TrimSpace(e); e != "" {
				assessed[lane+"|"+e] = true
			}
		}
	}

	findings := make([]secfindings.Finding, 0, 128)
	findings = append(findings, l.hardeningFindings(ctx, tenant, scanID, devices, enabled, addErr, mark)...)
	findings = append(findings, l.advisoryFindings(ctx, scanID, devices, enabled, mark)...)
	findings = append(findings, l.threatFindings(ctx, tenant, scanID, devices, enabled, addErr, mark)...)

	// Every finding's event is built — the truncated tail included — so the
	// present set is complete and a capped finding never reads as cleared.
	sortFindings(findings)
	events, present := l.buildEvents(findings, seg, scanID)

	// Bound the run (§9). The cap is applied AFTER a deterministic sort, so a
	// truncated run keeps the same prefix from one scan to the next instead of
	// oscillating between arbitrary subsets.
	if len(events) > l.maxFindings {
		st.Truncated = len(events) - l.maxFindings
		events = events[:l.maxFindings]
		l.metrics.AddTruncated(int64(st.Truncated))
		l.deps.LogWarn("security scan truncated at the per-tenant cap — some findings were NOT emitted this run",
			map[string]any{"tenant_seg": seg, "scan_id": scanID, "cap": l.maxFindings, "dropped": st.Truncated})
	}

	res := l.emitOnChange(ctx, tenant, scanID, start, events, present, assessed, addErr)
	st.Emitted, st.Transitions, st.Unchanged = res.verdicts, res.transitions, res.unchanged
	emitErr := res.err
	addErr("emit", emitErr)

	switch {
	case emitErr != nil && res.verdicts == 0 && len(events) > 0:
		st.Outcome = OutcomeError
	case len(st.Errors) > 0 || st.Truncated > 0:
		st.Outcome = OutcomePartial
	default:
		st.Outcome = OutcomeOK
	}
	l.finish(&st, start)
}

func (l *Lane) finish(st *ScanStatus, start time.Time) {
	end := l.deps.Now()
	st.DurationMS = end.Sub(start).Milliseconds()
	l.record(*st)
	l.metrics.RecordRun(st.TenantSeg, st.Outcome, end, end.Sub(start))
}

// ScanID mints the assessment-run id. It is stamped on every finding, rides the
// bus as attrs.scan_id, and the router uses hash(native_id|scan_id) as the
// OpenSearch _id — so it must be UNIQUE per run and STABLE within one.
//
// It is deliberately NOT part of native_id (L-01, 2026-09-03): native_id is the
// identity of the FINDING and has to stay stable across scans so `current=true`
// and the compliance scorecards can collapse a rule's history onto its newest
// verdict. The scan run is the VERDICT's identity, and it reaches storage
// through the _id — which is why uniqueness per run still matters here.
func ScanID(seg string, at time.Time) string {
	return "scan-" + seg + "-" + at.UTC().Format("20060102T150405.000Z")
}

// ruleEnablement resolves the tenant's rule catalog state: rule id → enabled.
// Overrides are overlaid onto the SHIPPED catalog, so a rule with no stored row
// defaults to ON (§5g: "no row" must never read as "not assessed").
func (l *Lane) ruleEnablement(ctx context.Context, tenant string) (map[string]bool, error) {
	states, err := l.deps.RuleStates(ctx, tenant)
	if err != nil {
		return nil, err
	}
	out := make(map[string]bool, 64)
	for _, r := range secapi.Apply(secapi.Catalog(), states) {
		out[r.RuleID] = r.Enabled
	}
	return out, nil
}

// ruleOn reports whether a rule id is enabled. An id the catalog does not know
// is treated as ENABLED — it cannot have been disabled, and a new rule ships on.
func ruleOn(enabled map[string]bool, id string) bool {
	if v, ok := enabled[id]; ok {
		return v
	}
	return true
}

// ── lane 1: hardening (posture + seam-aware exposure) ───────────────────────

func (l *Lane) hardeningFindings(ctx context.Context, tenant, scanID string,
	devices []Device, enabled map[string]bool, addErr func(string, error),
	mark func(lane string, entities ...string)) []secfindings.Finding {

	cfgSrc := l.deps.ConfigSource
	if cfgSrc == nil {
		// Config capture (T-config) is not built. An EMPTY source is the honest
		// input: every rule then reports "running-config unavailable — control
		// not assessed (fail-closed)" instead of a false clear.
		cfgSrc = hardening.MemConfigSource{}
	}
	out := make([]secfindings.Finding, 0, len(devices)*8)
	if len(devices) == 0 {
		return out
	}
	seams := l.seamResolver(ctx, tenant)
	// LICENCE-BEGIN — WithDialectGate is nil-safe: a nil DialectAllowed allows
	// every dialect, so this call is a no-op unless the integrator wired one.
	eng := hardening.NewEngine(hardening.DefaultCatalog(l.deps.Dialects...), cfgSrc, seams,
		hardening.WithClock(l.deps.Now), hardening.WithDialectGate(l.deps.DialectAllowed))
	// LICENCE-END
	for _, d := range devices {
		if ctx.Err() != nil {
			return out
		}
		fs, err := eng.Evaluate(ctx, hardening.Device{
			ID:       d.ID,
			Hostname: d.Name,
			Platform: d.Platform(),
			TenantID: d.TenantID, // §3a: stamped from the inventory row, never a body
		})
		if err != nil {
			addErr("hardening", fmt.Errorf("device %s: %w", d.ID, err))
			continue
		}
		// Evaluated: an episode of this device's that is not reported now has
		// genuinely stopped (a rule the tenant disabled included).
		mark(laneHardening, d.ID, d.Name, d.Address)
		for _, f := range fs {
			if !ruleOn(enabled, f.RawRuleID) {
				continue
			}
			f.ScanID = scanID
			out = append(out, f)
		}
	}
	return out
}

// ── lane 2: vendor advisory (exposure) ──────────────────────────────────────

// advisoryFindings runs the VendorAdvisoryProvider over the device inventory. A
// device that cannot be assessed (no vendor, no parsed version, an unprovisioned
// feed) yields an explicit UNASSESSED finding — never silence, which a UI would
// render as "clear" (§5g).
func (l *Lane) advisoryFindings(ctx context.Context, scanID string,
	devices []Device, enabled map[string]bool, mark func(lane string, entities ...string)) []secfindings.Finding {

	if l.deps.Advisory == nil {
		return nil // not configured: nothing was assessed, so nothing clears
	}
	if !ruleOn(enabled, l.deps.Advisory.Name()) {
		// The tenant switched the advisory lane off: its open episodes are no
		// longer reported, and that is a decision, not an outage.
		for _, d := range devices {
			mark(laneAdvisory, d.ID, d.Name, d.Address)
		}
		return nil
	}
	parse := l.deps.ParseSoftware
	if parse == nil {
		parse = defaultParseSoftware
	}
	out := make([]secfindings.Finding, 0, len(devices))
	for _, d := range devices {
		if ctx.Err() != nil {
			return out
		}
		// Every branch below reports this device (a verdict or an honest
		// UNASSESSED), so the device was assessed.
		mark(laneAdvisory, d.ID, d.Name, d.Address)
		res := secfindings.Resource{
			DeviceID: d.ID, DeviceName: d.Name, Hostname: d.Name, Address: d.Address,
			Kind: secfindings.KindNetworkDevice, Platform: d.Platform(),
		}.ResolvePlatform() // T9: one canonical platform identity on every finding
		product, version := parse(d.Vendor, d.OS, d.OSVersion)
		switch {
		case strings.TrimSpace(d.Vendor) == "":
			out = append(out, unassessedAdvisory(d.TenantID, scanID, res, l.deps.Now(),
				"vendor unknown (SNMP unreachable or unrecognized sysObjectID) — advisory exposure not assessed"))
			continue
		case product == "" || version == "":
			out = append(out, unassessedAdvisory(d.TenantID, scanID, res, l.deps.Now(),
				"OS product/version not present in sysDescr or os_version — advisory exposure not assessed"))
			continue
		}
		fs, err := advisory.FindingsFor(ctx, l.deps.Advisory,
			advisory.Device{Vendor: d.Vendor, Product: product, Version: version, Resource: res},
			advisory.EmitOptions{TenantID: d.TenantID, ScanID: scanID, Now: l.deps.Now()})
		if err != nil {
			out = append(out, unassessedAdvisory(d.TenantID, scanID, res, l.deps.Now(),
				"advisory provider could not assess this device: "+l.deps.Scrub(err.Error())))
			continue
		}
		out = append(out, fs...)
	}
	return out
}

// defaultParseSoftware is the fallback (vendor, os) → (product, version) split
// when the integrator injects no richer parser. It is deliberately conservative
// and NEVER invents a version — an unparseable OS string yields ("", ""), which
// the advisory lane reports as UNASSESSED rather than as "no CVEs apply".
func defaultParseSoftware(_, osStr, osVersion string) (product, version string) {
	fields := strings.Fields(strings.TrimSpace(osStr))
	if len(fields) >= 2 {
		return fields[0], fields[len(fields)-1]
	}
	// One token in OS (the "SR Linux"-shaped row) — take the product from it and
	// the version from the row's explicit leaf, if it has one. Still never
	// invents: no leaf, no version, and the caller reports UNASSESSED.
	if len(fields) == 1 {
		if v := strings.Fields(strings.TrimSpace(osVersion)); len(v) > 0 {
			return fields[0], v[len(v)-1]
		}
	}
	return "", ""
}

// unassessedAdvisory builds the honest non-verdict for one device.
func unassessedAdvisory(tenant, scanID string, res secfindings.Resource, now time.Time, why string) secfindings.Finding {
	f := secfindings.Finding{
		ID:            "advisory-unassessed",
		Source:        secfindings.SourceVendorAPI,
		ScanID:        scanID,
		Time:          now,
		TenantID:      tenant,
		EvidenceClass: secfindings.EvidenceExposure,
		ControlID:     "advisory-unassessed",
		ControlTitle:  "Vendor advisory exposure not assessed",
		Category:      "vulnerability",
		Severity:      secfindings.SeverityInfo,
		Resource:      res,
		Intended:      "Every device's running version is checked against the vendor advisory feed.",
		Detail:        why,
		Remediation:   "Provision the offline advisory feed (VULN_FEED_PATH) or complete device vendor/version discovery.",
		RawRuleID:     "advisory-unassessed",
	}
	f.SetStatus(secfindings.StatusUnknown)
	return f
}

// ── lane 3: threat detection (signal) ───────────────────────────────────────

// threatFindings runs the device-log detections over the tenant's syslog window
// and the flow-behavioral detections over its ClickHouse flows. The two families
// run as SEPARATE Detect passes on purpose: threatlane's engine fails closed on
// either source, so a ClickHouse outage must not take the syslog detections down
// with it.
func (l *Lane) threatFindings(ctx context.Context, tenant, scanID string,
	devices []Device, enabled map[string]bool, addErr func(string, error),
	mark func(lane string, entities ...string)) []secfindings.Finding {

	// A detection read over an EMPTY inventory is not evidence that an open
	// detection stopped (an inventory that has not loaded yet looks exactly
	// like this), so the threat and gap lanes only count as assessed when
	// there were devices to assess.
	markTenant := func(lane string) {
		if len(devices) > 0 {
			mark(lane, laneAll)
		}
	}

	cat := threatlane.DefaultCatalog()
	until := l.deps.Now()
	win := l.detectionWindow(tenant, until)
	// Record where this pass STARTS before reading anything. The mark means
	// "everything before this instant is either read or written off", so a
	// tenant that has none yet gets one now — which is what lets a FAILED pass
	// be retried from the same place instead of being stepped over by the next
	// tick's now-minus-interval.
	l.seedMark(tenant, win.since)
	out := make([]secfindings.Finding, 0, 32)

	read := true
	logEng := threatlane.NewEngine(cat, l.LogSource(tenant, devices, win.since, until), threatlane.MemFlowSource(nil),
		threatlane.WithClock(l.deps.Now), threatlane.WithScanID(scanID))
	if fs, err := logEng.Detect(ctx); err != nil {
		addErr("threat-device-log", err)
		read = false
	} else {
		out = append(out, fs...)
		markTenant(laneThreatLog)
	}

	// The flow reader measures its window backwards from the DATABASE clock, so
	// it takes the window's LENGTH rather than its start. A zero-or-negative
	// span (a mark at or ahead of the clock) means there is nothing new to read
	// and is floored at one second, never left to fall back to a default that
	// would silently widen the read.
	flowWindow := until.Sub(win.since)
	if flowWindow <= 0 {
		flowWindow = time.Second
	}
	flowEng := threatlane.NewEngine(cat, threatlane.MemLogSource(nil), l.FlowSource(tenant, devices, flowWindow),
		threatlane.WithClock(l.deps.Now), threatlane.WithScanID(scanID))
	if fs, err := flowEng.Detect(ctx); err != nil {
		addErr("threat-flow", err)
		read = false
	} else {
		out = append(out, fs...)
		markTenant(laneThreatFlow)
	}
	// The gap verdict is decided afresh every pass: a gap verdict from an
	// earlier pass that is not repeated now has closed.
	markTenant(laneGap)

	kept := out[:0]
	for _, f := range out {
		if !ruleOn(enabled, f.RawRuleID) {
			continue
		}
		kept = append(kept, f)
	}

	// The mark advances ONLY when both readers succeeded. A failed read leaves
	// the mark where it was, so the next pass re-covers the window instead of
	// stepping over telemetry nobody ever looked at.
	if read {
		l.advanceMark(tenant, until)
	}

	// A stretch of time that was NOT read is reported, per device, as an
	// UNASSESSED verdict. Silence here is indistinguishable from "we looked and
	// found nothing", which is the one thing a detection lane must never say
	// about a window it skipped (§5g, §10).
	if win.gap {
		l.deps.LogWarn("threat-detection window gap — the period before this scan was NOT assessed",
			map[string]any{
				"tenant_seg": l.deps.TenantSeg(tenant), "scan_id": scanID,
				"gap_from": win.gapFrom.UTC().Format(time.RFC3339), "gap_to": win.gapTo.UTC().Format(time.RFC3339),
				"reason": win.reason,
			})
		for _, d := range devices {
			kept = append(kept, unassessedDetection(tenant, scanID, l.deps.Now(), d, win))
		}
	}
	return kept
}

// detectWindow is one pass's resolved detection window, plus the stretch of
// time (if any) this pass will NOT read.
type detectWindow struct {
	// since is the start of the window this pass reads; the end is always now.
	since time.Time
	// gap is true when time before `since` went unread and nothing else will
	// ever come back for it.
	gap            bool
	gapFrom, gapTo time.Time
	reason         string
}

// detectionWindow resolves [since, until] for one tenant from the high-water
// mark, and reports whatever it could not cover.
//
// The old rule was `since = until - interval`, recomputed every pass. The real
// spacing between passes is a JITTERED interval PLUS the scan's own duration,
// so that rule left a sliver unread on EVERY tick, a whole interval unread on a
// skipped tick, and the entire outage unread across a restart — with no finding
// and no verdict. Resuming from the mark closes all three.
func (l *Lane) detectionWindow(tenant string, until time.Time) detectWindow {
	last, ok := l.mark(tenant)
	if !ok {
		w := detectWindow{since: until.Add(-l.interval)}
		if l.deps.Watermarks == nil {
			// No mark and nowhere to keep one. This pass cannot know what the
			// last one covered — including whether there WAS a last one — so it
			// says that rather than implying the interval before it was clean.
			w.gap, w.gapTo = true, w.since
			w.reason = "no detection high-water mark is persisted (" + EnvWatermarkFile +
				" is not configured), so any period before this window — a restart or a missed tick included — was not assessed"
		}
		return w
	}
	if last.After(until) {
		// A mark ahead of the clock (a clock step, or a pinned test clock).
		// Reading nothing is correct; claiming a gap would not be.
		return detectWindow{since: until}
	}
	if floor := until.Add(-l.maxLookback); last.Before(floor) {
		return detectWindow{
			since: floor, gap: true, gapFrom: last, gapTo: floor,
			reason: "the detection lane resumed after " + until.Sub(last).Round(time.Second).String() +
				", which is further back than one pass may read; the stretch before this window was not assessed",
		}
	}
	return detectWindow{since: last}
}

// mark reads one tenant's high-water mark.
func (l *Lane) mark(tenant string) (time.Time, bool) {
	l.marksMu.Lock()
	defer l.marksMu.Unlock()
	at, ok := l.marks[tenant]
	return at, ok
}

// advanceMark moves one tenant's high-water mark forward. It only ever moves
// forward: a late or replayed pass can never pull the resume point backwards.
func (l *Lane) advanceMark(tenant string, until time.Time) {
	l.marksMu.Lock()
	prev, ok := l.marks[tenant]
	if ok && !until.After(prev) {
		l.marksMu.Unlock()
		return
	}
	l.marks[tenant] = until.UTC()
	l.marksMu.Unlock()
	l.persistMark(tenant, until)
}

// seedMark sets a tenant's first mark to the start of the window about to be
// read. It never overwrites one that already exists.
func (l *Lane) seedMark(tenant string, since time.Time) {
	l.marksMu.Lock()
	if _, ok := l.marks[tenant]; ok {
		l.marksMu.Unlock()
		return
	}
	l.marks[tenant] = since.UTC()
	l.marksMu.Unlock()
	l.persistMark(tenant, since)
}

// persistMark writes a mark through to the durable store. A store that refuses
// the write is LOGGED, never swallowed: the in-memory mark stands (this process
// knows what it read), but the operator is told that a restart will re-open the
// window as a gap.
func (l *Lane) persistMark(tenant string, at time.Time) {
	if l.deps.Watermarks == nil {
		return
	}
	if err := l.deps.Watermarks.Save(tenant, at); err != nil {
		l.deps.LogWarn("detection high-water mark could not be persisted — a restart will re-open this window as a gap",
			map[string]any{"tenant_seg": l.deps.TenantSeg(tenant), "err": l.deps.Scrub(err.Error())})
	}
}

// unassessedDetection is the honest non-verdict for a stretch of time the
// detection lane did not read, stamped on one device so it grounds like every
// other finding (the advisory lane's unassessed verdict works the same way).
func unassessedDetection(tenant, scanID string, now time.Time, d Device, w detectWindow) secfindings.Finding {
	res := secfindings.Resource{
		DeviceID: d.ID, DeviceName: d.Name, Hostname: d.Name, Address: d.Address,
		Kind: secfindings.KindNetworkDevice, Platform: d.Platform(),
	}.ResolvePlatform()
	detail := w.reason
	if !w.gapFrom.IsZero() {
		detail += " (" + w.gapFrom.UTC().Format(time.RFC3339) + " to " + w.gapTo.UTC().Format(time.RFC3339) + ")"
	}
	f := secfindings.Finding{
		ID:            "detection-window-unassessed",
		Source:        secfindings.SourceNetRule,
		ScanID:        scanID,
		Time:          now,
		TenantID:      tenant,
		EvidenceClass: secfindings.EvidenceSignal,
		ControlID:     "detection-window-unassessed",
		ControlTitle:  "Threat detection window not fully assessed",
		Category:      "detection",
		Severity:      secfindings.SeverityInfo,
		Resource:      res,
		Intended:      "Every minute of device-log and flow telemetry is read by the detection rules exactly once.",
		Detail:        detail,
		Remediation:   "Persist the detection high-water mark (" + EnvWatermarkFile + ") and keep the lane running; re-run a scan once the source is available again.",
		RawRuleID:     "detection-window-unassessed",
	}
	f.SetStatus(secfindings.StatusUnknown)
	return f
}

// ── emit ────────────────────────────────────────────────────────────────────

// buildEvents converts every finding into its bus event, in order, and returns
// the set of native ids the scan reported. A finding that cannot ground (no
// evidence class, no subject, no verdict time, no owning tenant) is refused and
// counted, never guessed — exactly the refusal the producer used to make.
func (l *Lane) buildEvents(findings []secfindings.Finding, seg, scanID string) ([]secbus.EvidenceEvent, map[string]bool) {
	events := make([]secbus.EvidenceEvent, 0, len(findings))
	present := make(map[string]bool, len(findings))
	refused := 0
	for _, f := range findings {
		ev, err := secbus.FromFinding(f)
		if err == nil && strings.TrimSpace(ev.TenantID) == "" {
			err = errors.New("secbus: finding carries no owning tenant")
		}
		if err != nil {
			refused++
			continue
		}
		events = append(events, ev)
		present[ev.NativeID] = true
	}
	if refused > 0 {
		l.metrics.AddUngroundable(int64(refused))
		l.deps.LogWarn("security findings refused at the bus seam — they could not be grounded and were NOT emitted",
			map[string]any{"tenant_seg": seg, "scan_id": scanID, "refused": refused})
	}
	return events, present
}

// emitResult is what one scan put on the bus.
type emitResult struct {
	verdicts    int // verdict records published (both topics; clears are not verdicts)
	transitions int // records published onto netops.security
	unchanged   int // verdicts routed to the audit topic only
	err         error
}

// emitOnChange is the D2 emission (episodes.go): transitions onto
// netops.security, re-confirmed verdicts onto netops.security.audit, then the
// tenant's episode state committed.
func (l *Lane) emitOnChange(ctx context.Context, tenant, scanID string, now time.Time,
	items []secbus.EvidenceEvent, present, assessed map[string]bool, addErr func(string, error)) emitResult {

	var res emitResult
	tr, err := l.track(ctx, tenant)
	if err != nil {
		// State unknown: a transition cannot be told from a re-confirmation.
		// Every verdict still reaches the findings store (audit topic) and the
		// engine is told NOTHING this pass; the next pass retries the load. A
		// finding still open when state is readable again is announced then
		// (delayed); one that opened AND closed inside the unreadable window is
		// never announced at all — lost to the engine, though every scan of it
		// is in the store (stamped "unclassified"). Never a burst. Alerted by
		// SecurityEpisodeStateErrors / SecurityLaneTransitionsStalled.
		l.metrics.AddStateError("load")
		addErr("episode-state", err)
		stamped := make([]secbus.EvidenceEvent, 0, len(items))
		for _, ev := range items {
			attrs := make(map[string]any, len(ev.Attrs)+1)
			for k, v := range ev.Attrs {
				attrs[k] = v
			}
			ev.Attrs = attrs
			secbus.StampEpisode(&ev, secbus.TransitionUnclassified, time.Time{}, "")
			stamped = append(stamped, ev)
		}
		n, _, perr := l.publishEvents(ctx, tenant, l.audit, stamped)
		res.verdicts, res.err = n, perr
		return res
	}

	if !tr.seeded {
		open, src := l.seed(ctx, tenant, tr, items)
		tr.pending = mergeCommit(tr.pending, EpisodeCommit{Upserts: open, SeedSource: src})
	}
	plan := planScan(tr, tenant, scanID, now, items, present, assessed, l.deps.EmitClears)

	// 1. Transitions → the engine's lane.
	trEvents := make([]secbus.EvidenceEvent, 0, len(plan.transitions))
	for _, it := range plan.transitions {
		trEvents = append(trEvents, it.ev)
	}
	n, outcomes, perr := l.publishEvents(ctx, tenant, l.producer, trEvents)
	res.transitions, res.err = n, perr
	lost := map[string]string{}
	for i, it := range plan.transitions {
		l.metrics.RecordTransitions(it.transition, outcomes[i].String(), 1)
		if outcomes[i] != sentPublished {
			// Dead-lettered or lost: the engine did not get it either way
			// (nothing replays netops.deadletter into netops.security), so
			// the transition is retried next scan.
			lost[it.nativeID] = it.transition
		}
		if outcomes[i] == sentPublished && it.transition != secbus.TransitionClear {
			res.verdicts++
		}
	}
	if plan.withheld > 0 {
		l.metrics.RecordTransitions(secbus.TransitionClear, outcomeWithheld, int64(plan.withheld))
	}
	plan.revertLost(lost)

	// 2. Re-confirmed verdicts → the findings store only.
	n, _, perr = l.publishEvents(ctx, tenant, l.audit, plan.unchanged)
	res.verdicts += n
	res.unchanged = len(plan.unchanged)
	l.metrics.AddUnchanged(int64(len(plan.unchanged)))
	if res.err == nil {
		res.err = perr
	}
	l.metrics.AddPruned(int64(plan.pruned))

	// 3. Commit. A refused commit is carried forward and retried with the next
	// scan's delta: the in-memory view stands (this process knows what it sent),
	// and dropping the delta would make a restart re-announce it.
	tr.apply(plan, present, now)
	commit := mergeCommit(tr.pending, plan.commit())
	if cerr := l.episodes.Commit(ctx, tenant, commit); cerr != nil {
		tr.pending = commit
		l.metrics.AddStateError("commit")
		addErr("episode-state", fmt.Errorf("finding episode state could not be persisted (kept in memory, retried next scan): %w", cerr))
	} else {
		tr.pending = EpisodeCommit{}
	}
	return res
}

// sendOutcome is what became of one record.
type sendOutcome uint8

const (
	sentPublished sendOutcome = iota
	sentDeadLettered
	sentLost
)

// outcomeWithheld labels a clear closed in state but not emitted.
const outcomeWithheld = "withheld"

func (o sendOutcome) String() string {
	switch o {
	case sentDeadLettered:
		return "dead_lettered"
	case sentLost:
		return "lost"
	default:
		return "emitted"
	}
}

// publishEvents publishes events through one producer in bounded batches,
// keyed by tenant. A batch that exhausts the producer's bounded retry is
// DEAD-LETTERED and is never counted as lost while a durable copy exists. It
// returns the number published, every record's outcome, and the first error.
func (l *Lane) publishEvents(ctx context.Context, tenant string, prod *secbus.Producer,
	evs []secbus.EvidenceEvent) (int, []sendOutcome, error) {

	outcomes := make([]sendOutcome, len(evs))
	if len(evs) == 0 {
		return 0, outcomes, nil
	}
	published := 0
	var firstErr error
	before := prod.Metrics().Snapshot()
	for start := 0; start < len(evs); start += emitBatch {
		end := start + emitBatch
		if end > len(evs) {
			end = len(evs)
		}
		batch := evs[start:end]
		n, err := prod.PublishEvents(ctx, batch)
		if err != nil {
			l.metrics.AddEmitFailure(1)
			if firstErr == nil {
				firstErr = err
			}
			o := sentDeadLettered
			if !l.deadLetter(ctx, tenant, batch, err) {
				o = sentLost
			}
			for i := start; i < end; i++ {
				outcomes[i] = o
			}
			continue
		}
		published += n
		for _, class := range evidenceClasses {
			l.metrics.RecordEmitted(class, countVerdicts(batch, class))
		}
	}
	after := prod.Metrics().Snapshot()
	l.metrics.AddUngroundable(after.Skipped - before.Skipped)
	return published, outcomes, firstErr
}

// countVerdicts counts the verdict records (clears are not verdicts) of one
// evidence class in a batch.
func countVerdicts(evs []secbus.EvidenceEvent, class string) int {
	n := 0
	for _, ev := range evs {
		if secbus.IsClearKind(ev.Kind) {
			continue
		}
		if c, _ := ev.Attrs["evidence_class"].(string); c == class {
			n++
		}
	}
	return n
}

// deadLetter preserves a batch the bus refused and reports whether a durable
// copy now exists. The LADDER (the 189 persist contract): the dead-letter TOPIC
// first, then the local SPOOL, and only when both fail does `lost_total` move —
// `lost` is reserved for evidence with no durable copy anywhere, never for
// evidence sitting in a dead-letter sink. The record keeps attrs.transition, so
// a replay knows which topic it belongs on (unchanged → the audit topic).
func (l *Lane) deadLetter(ctx context.Context, tenant string, evs []secbus.EvidenceEvent, cause error) bool {
	recs := make([]Record, 0, len(evs))
	for _, ev := range evs {
		recs = append(recs, Record{Key: ev.TenantID, Value: ev})
	}
	if len(recs) == 0 {
		return true
	}
	seg := l.deps.TenantSeg(tenant)
	busErr := l.deadLetterToBus(ctx, recs, cause)
	if busErr == nil {
		l.metrics.AddDeadLettered(int64(len(recs)))
		l.deps.LogError("security evidence DEAD-LETTERED onto "+DeadLetterTopic+" after the bounded retry — it is preserved, not lost",
			map[string]any{"tenant_seg": seg, "records": len(recs), "cause": cause.Error()})
		return true
	}
	if l.deps.Spool != nil {
		serr := l.deps.Spool(tenant, recs, cause)
		if serr == nil {
			l.metrics.AddDeadLettered(int64(len(recs)))
			l.deps.LogError("security evidence dead-lettered to the LOCAL SPOOL — the dead-letter topic is unreachable",
				map[string]any{"tenant_seg": seg, "records": len(recs),
					"bus_err": busErr.Error(), "cause": cause.Error()})
			return true
		}
		l.metrics.AddLost(int64(len(recs)))
		l.deps.LogError("security evidence LOST — neither the bus, the dead-letter topic nor the local spool accepted it",
			map[string]any{"tenant_seg": seg, "records": len(recs),
				"bus_err": busErr.Error(), "spool_err": serr.Error(), "cause": cause.Error()})
		return false
	}
	l.metrics.AddLost(int64(len(recs)))
	l.deps.LogError("security evidence LOST — the dead-letter topic is unreachable and no local spool is configured",
		map[string]any{"tenant_seg": seg, "records": len(recs),
			"bus_err": busErr.Error(), "cause": cause.Error()})
	return false
}

// deadLetterToBus produces the batch onto netops.deadletter in the SAME shape
// vector's deadletter_encoded transform emits, so both tiers land in the one
// netops-deadletter-* index under one template.
func (l *Lane) deadLetterToBus(ctx context.Context, recs []Record, cause error) error {
	now := l.deps.Now()
	out := make([]Record, 0, len(recs))
	for _, r := range recs {
		out = append(out, Record{Key: r.Key, Value: map[string]any{
			"dropped_at": now.UTC().Format(time.RFC3339Nano),
			"lane":       "security_lane",
			"reason":     "producer_retries_exhausted",
			"detail":     l.deps.Scrub(cause.Error()),
			"raw":        r.Value,
		}})
	}
	n, err := l.deps.Publish(ctx, DeadLetterTopic, out)
	if err != nil {
		return err
	}
	if n == 0 && len(out) > 0 {
		return errors.New("dead-letter transport accepted nothing (bus bridge disabled?)")
	}
	return nil
}

// sortFindings imposes a deterministic total order across lanes so a truncated
// run is reproducible and a diff of two runs reflects real change (§11).
func sortFindings(fs []secfindings.Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.EvidenceClass != b.EvidenceClass {
			return a.EvidenceClass < b.EvidenceClass
		}
		if a.Resource.DeviceID != b.Resource.DeviceID {
			return a.Resource.DeviceID < b.Resource.DeviceID
		}
		if a.RawRuleID != b.RawRuleID {
			return a.RawRuleID < b.RawRuleID
		}
		return a.ID < b.ID
	})
}

// toRecords adapts the producer's secbus.Record batch onto the integrator-facing
// Record type. One loop, one place — the seam that keeps main.go free of any
// security import but this package.
func toRecords(in []secbus.Record) []Record {
	out := make([]Record, 0, len(in))
	for _, r := range in {
		out = append(out, Record{Key: r.Key, Value: r.Value})
	}
	return out
}
