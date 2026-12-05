// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"sort"
	"strings"
	"sync"
	"time"

	"netops/backend/notify"
)

// Message kinds — the closed `kind` label of the message counter.
const (
	KindSingle     = "single"
	KindChange     = "change"
	KindAdvisory   = "advisory"
	KindFleet      = "fleet"
	KindFlapping   = "flapping"
	KindLeftBehind = "left_behind"
	KindDigest     = "digest"
	KindResolve    = "resolve"
	// KindAdvisoryUpdate is an advisory message re-sent because a NEW device
	// joined it (the counter's kind label; the message's own Kind stays
	// "advisory").
	KindAdvisoryUpdate = "advisory_update"
)

// Message is one outbound notification, already redacted. ID is stable for
// its episode (or group), so a destination with dedup semantics (PagerDuty)
// opens and closes the same incident.
type Message struct {
	ID       string
	Tenant   string
	Kind     string
	Severity string
	Title    string
	Summary  string
	Lines    []string
	DeviceID string
	Type     string
	At       time.Time
}

// Delivery hands messages to the tenant's own destinations. The composition
// root implements it over notify.TenantWatchRouter, one router per route of
// Routes() (RouteFor picks it): critical → every configured lane, warning →
// chat + email, digests and flapping notes → chat + email. tenant is always
// the episode's owner, already checked by customerTenant.
type Delivery interface {
	Fire(tenant string, m Message)
	// Update re-sends an already-fired message (same ID) with new content: an
	// advisory message that gained a device. PagerDuty appends to the incident
	// it opened; message lanes get the new text.
	Update(tenant string, m Message)
	Resolve(tenant string, m Message)
	Notice(tenant string, m Message) int
}

// QuietHours hold warnings to the next digest (critical bypasses). OFF by
// default (owner 2026-12-03).
type QuietHours struct {
	Enabled   bool   `json:"enabled"`
	StartHour int    `json:"start_hour"`
	EndHour   int    `json:"end_hour"`
	TZ        string `json:"tz"`
}

// Config is the delivery policy. Zero fields take the defaults below.
type Config struct {
	Gather          time.Duration `json:"-"`
	FleetThreshold  int           `json:"fleet_threshold"`
	FleetWindow     time.Duration `json:"-"`
	FlapThreshold   int           `json:"flap_threshold"`
	FlapWindow      time.Duration `json:"-"`
	HourlyCap       int           `json:"hourly_cap"`
	CapReserve      int           `json:"cap_reserve_critical"`
	DigestHourUTC   int           `json:"digest_hour_utc"`
	PersistWindows  int           `json:"persist_windows"`
	EventCloseAfter time.Duration `json:"-"`
	RetainResolved  time.Duration `json:"-"`
	MaxListed       int           `json:"max_listed"`
	QuietHours      QuietHours    `json:"quiet_hours"`
}

// Defaults (owner policy 2026-12-03 where it names a number).
const (
	DefaultGather          = time.Minute
	DefaultFleetThreshold  = 5
	DefaultFleetWindow     = 10 * time.Minute
	DefaultFlapThreshold   = 3 // more than 3 flips in the window is flapping
	DefaultFlapWindow      = 24 * time.Hour
	DefaultHourlyCap       = 30
	DefaultCapReserve      = 10
	DefaultDigestHourUTC   = 8
	DefaultPersistWindows  = 3
	DefaultEventCloseAfter = time.Hour
	DefaultRetainResolved  = 30 * 24 * time.Hour
	DefaultMaxListed       = 20
	DefaultTick            = 30 * time.Second
	maxFlips               = 16
	listLimit              = 5000
	opTimeout              = 15 * time.Second
)

func (c Config) withDefaults() Config {
	if c.Gather <= 0 {
		c.Gather = DefaultGather
	}
	if c.FleetThreshold <= 1 {
		c.FleetThreshold = DefaultFleetThreshold
	}
	if c.FleetWindow <= 0 {
		c.FleetWindow = DefaultFleetWindow
	}
	if c.FlapThreshold <= 0 {
		c.FlapThreshold = DefaultFlapThreshold
	}
	if c.FlapWindow <= 0 {
		c.FlapWindow = DefaultFlapWindow
	}
	if c.HourlyCap <= 0 {
		c.HourlyCap = DefaultHourlyCap
	}
	if c.CapReserve < 0 || c.CapReserve >= c.HourlyCap {
		c.CapReserve = min(DefaultCapReserve, c.HourlyCap/3)
	}
	if c.DigestHourUTC < 0 || c.DigestHourUTC > 23 {
		c.DigestHourUTC = DefaultDigestHourUTC
	}
	if c.PersistWindows <= 0 {
		c.PersistWindows = DefaultPersistWindows
	}
	if c.EventCloseAfter <= 0 {
		c.EventCloseAfter = DefaultEventCloseAfter
	}
	if c.RetainResolved <= 0 {
		c.RetainResolved = DefaultRetainResolved
	}
	if c.MaxListed <= 0 {
		c.MaxListed = DefaultMaxListed
	}
	return c
}

// Deps are the notifier's injected collaborators (§5).
type Deps struct {
	Store    Store    // required
	Delivery Delivery // required
	// Tenants lists the customer tenants Tick sweeps. Required.
	Tenants func() []string
	// Covered reports whether a device is inside one of its tenant's active
	// maintenance windows for this rule. Optional: nil never holds.
	Covered func(tenant, device, site, rule string, at time.Time) bool
	// Redact masks usernames (and credentials) in outbound text. Required: a
	// notifier that cannot redact does not start.
	Redact func(string) string
	// DeviceName names a device of the tenant for messages (optional). It must
	// answer "" for a device the tenant does not own.
	DeviceName func(tenant, deviceID string) string
	Now        func() time.Time
	Log        func(level, msg string, fields map[string]any)
	Config     Config
}

// Notifier turns observations into notifications. Observe/Resolve/Tick are
// serialised by one mutex: the volumes are human-scale, and serial decisions
// are what make the dedup and grouping provable.
type Notifier struct {
	d       Deps
	cfg     Config
	types   registryIndex
	metrics *Metrics

	mu      sync.Mutex
	budgets map[string]*notify.PushBudget
}

// New validates the deps, failing closed.
func New(d Deps) (*Notifier, error) {
	if d.Store == nil || d.Delivery == nil || d.Tenants == nil || d.Redact == nil {
		return nil, errors.New("secnotify: Store, Delivery, Tenants and Redact are required")
	}
	if err := validateRegistry(Registry()); err != nil {
		return nil, err
	}
	if d.Now == nil {
		d.Now = time.Now
	}
	cfg := d.Config.withDefaults()
	return &Notifier{d: d, cfg: cfg, types: newRegistryIndex(), metrics: newMetrics(), budgets: map[string]*notify.PushBudget{}}, nil
}

// Metrics returns the counters (for /metrics).
func (n *Notifier) Metrics() *Metrics {
	if n == nil {
		return nil
	}
	return n.metrics
}

// Config returns the effective policy (for the policy view).
func (n *Notifier) Config() Config { return n.cfg }

func (n *Notifier) now() time.Time { return n.d.Now().UTC() }

func (n *Notifier) logf(level, msg string, fields map[string]any) {
	if n.d.Log != nil {
		n.d.Log(level, msg, fields)
	}
}

// redact masks usernames and credentials, then bounds.
func (n *Notifier) redact(s string, limit int) string {
	return clean(n.d.Redact(clean(s, limit*2)), limit)
}

// ── observe / resolve ───────────────────────────────────────────────────────

// Observe reports that an observation holds now. Repeats inside an open
// episode refresh it and send nothing.
func (n *Notifier) Observe(ctx context.Context, o Observation) error {
	if n == nil {
		return nil
	}
	tenant, ok := customerTenant(o.Tenant)
	if !ok {
		n.metrics.suppress("no_tenant")
		return nil
	}
	typ, ok := n.types[o.Type]
	if !ok {
		n.metrics.suppress("unknown_type")
		n.logf("warn", "a security observation of an unregistered type was refused", map[string]any{"type": clean(o.Type, maxTypeLen)})
		return nil
	}
	subject := clean(o.Subject, maxSubjectLen)
	if subject == "" {
		n.metrics.suppress("no_subject")
		return nil
	}
	class := typ.ClassFor(o.Escalated, o.Severity)
	now := n.now()
	at := o.At.UTC()
	if at.IsZero() || at.After(now) {
		at = now
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()

	n.mu.Lock()
	defer n.mu.Unlock()
	id := EpisodeID(tenant, typ.ID, subject)
	ep, found, err := n.d.Store.Get(ctx, tenant, false, id)
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("secnotify: read episode: %w", err)
	}
	n.metrics.observe(class.Severity)
	if found && ep.State == StateOpen {
		ep.LastSeenAt = at
		// A higher class inside an open episode (an escalation) is kept for the
		// record; it does not re-send. New evidence (an advisory's feature check
		// that now confirms the exposure) refreshes the stored text, so the
		// product and any later message say what is known now.
		if s := n.redact(o.Summary, maxTextLen); s != "" {
			ep.Summary = s
		}
		if len(o.Details) > 0 {
			ep.Details = ep.Details[:0:0]
			for i, d := range o.Details {
				if i == maxDetails {
					break
				}
				if s := n.redact(d, maxDetailLen); s != "" {
					ep.Details = append(ep.Details, s)
				}
			}
		}
		n.metrics.suppress("duplicate")
		return n.put(ctx, tenant, ep)
	}
	ep = n.openEpisode(ep, found, tenant, id, typ, class, subject, o, at)

	switch {
	case ep.Flapping && n.flapStarted(ep):
		n.sendFlapping(tenant, typ, &ep, now)
	case ep.Flapping:
		ep.Notified = NoteFlapping
		n.metrics.suppress("flapping")
	case class.Delivery == DeliverShown:
		ep.Notified = NoteShown
		n.metrics.suppress("shown")
	case class.Delivery == DeliverDigest:
		n.toDigest(&ep, DigestReasonClass)
	case typ.Change && n.covered(tenant, ep, typ, at):
		ep.Notified = NoteHeld
		n.metrics.suppress("maintenance")
	case class.Severity == SevWarning && n.quiet(now):
		n.toDigest(&ep, DigestReasonQuietHours)
		n.metrics.suppress("quiet_hours")
	default:
		ep.Notified, ep.PendingSince = NotePending, now
	}
	return n.put(ctx, tenant, ep)
}

// openEpisode starts (or restarts) an episode from an observation.
func (n *Notifier) openEpisode(prev Episode, found bool, tenant, id string, typ ObservationType, class Class, subject string, o Observation, at time.Time) Episode {
	ep := Episode{TenantID: tenant, ID: id, Type: typ.ID, Subject: subject}
	if found {
		ep.Opens, ep.Flips, ep.Flapping = prev.Opens, prev.Flips, prev.Flapping
		ep.DigestedAt = prev.DigestedAt
	}
	ep.Opens++
	ep.DeviceID, ep.DeviceName = clean(o.DeviceID, maxSubjectLen), clean(o.DeviceName, maxSubjectLen)
	ep.Site, ep.Control = clean(o.Site, maxSubjectLen), clean(o.Control, maxSubjectLen)
	if ep.Control == "" {
		ep.Control = typ.ID
	}
	switch {
	case o.ChangeID != "":
		ep.GroupKey = "change:" + clean(o.ChangeID, maxGroupKeyLen)
	case o.AdvisoryID != "":
		ep.GroupKey = "advisory:" + clean(o.AdvisoryID, maxGroupKeyLen)
	}
	ep.Severity, ep.Delivery = class.Severity, class.Delivery
	ep.Summary = n.redact(o.Summary, maxTextLen)
	for i, d := range o.Details {
		if i == maxDetails {
			break
		}
		if s := n.redact(d, maxDetailLen); s != "" {
			ep.Details = append(ep.Details, s)
		}
	}
	ep.ByUser = o.ByDeviceUser
	ep.State, ep.OpenedAt, ep.LastSeenAt = StateOpen, at, at

	// Flap accounting: the open instants inside the window. MORE than
	// FlapThreshold re-opens (the first open is not a flip) is flapping; a
	// quiet window ends it.
	kept := ep.Flips[:0:0]
	for _, f := range ep.Flips {
		if at.Sub(f) < n.cfg.FlapWindow {
			kept = append(kept, f)
		}
	}
	kept = append(kept, at)
	if len(kept) > maxFlips {
		kept = kept[len(kept)-maxFlips:]
	}
	ep.Flips = kept
	ep.Flapping = len(kept)-1 > n.cfg.FlapThreshold
	return ep
}

// flapStarted reports the open that crossed the flap threshold (the one that
// is announced); later opens while flapping are folded.
func (n *Notifier) flapStarted(ep Episode) bool {
	return len(ep.Flips)-1 == n.cfg.FlapThreshold+1
}

func (n *Notifier) covered(tenant string, ep Episode, typ ObservationType, at time.Time) bool {
	if n.d.Covered == nil || ep.DeviceID == "" {
		return false
	}
	return n.d.Covered(tenant, ep.DeviceID, ep.Site, "security."+typ.ID, at)
}

func (n *Notifier) toDigest(ep *Episode, reason string) {
	ep.Notified, ep.PendingDigest, ep.DigestReason = NoteDigest, true, reason
}

// quiet reports whether now is inside the configured quiet hours.
func (n *Notifier) quiet(now time.Time) bool {
	q := n.cfg.QuietHours
	if !q.Enabled || q.StartHour == q.EndHour {
		return false
	}
	loc := time.UTC
	if tz := strings.TrimSpace(q.TZ); tz != "" && !strings.EqualFold(tz, "utc") {
		l, err := time.LoadLocation(tz)
		if err != nil {
			return false // an invalid zone never silences (fail toward noisy)
		}
		loc = l
	}
	h := now.In(loc).Hour()
	if q.StartHour < q.EndHour {
		return h >= q.StartHour && h < q.EndHour
	}
	return h >= q.StartHour || h < q.EndHour
}

// Resolve reports that an observation no longer holds.
func (n *Notifier) Resolve(ctx context.Context, tenant, typeID, subject string, at time.Time) error {
	if n == nil {
		return nil
	}
	t, ok := customerTenant(tenant)
	if !ok {
		return nil
	}
	if _, ok := n.types[typeID]; !ok {
		return nil
	}
	subject = clean(subject, maxSubjectLen)
	now := n.now()
	if at.IsZero() || at.After(now) {
		at = now
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	n.mu.Lock()
	defer n.mu.Unlock()
	ep, found, err := n.d.Store.Get(ctx, t, false, EpisodeID(t, typeID, subject))
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("secnotify: read episode: %w", err)
	}
	if !found || ep.State != StateOpen {
		return nil
	}
	return n.closeEpisode(ctx, t, ep, at, true)
}

// closeEpisode resolves an open episode and closes whatever it rode.
func (n *Notifier) closeEpisode(ctx context.Context, tenant string, ep Episode, at time.Time, announce bool) error {
	ep.State, ep.ResolvedAt, ep.LastSeenAt = StateResolved, at, at
	switch ep.Notified {
	case NotePending, NoteHeld:
		// Never sent: fixed inside the gather or inside the maintenance window.
		ep.Notified = NoteDropped
	case NoteSent:
		if announce && ep.MessageID != "" {
			if err := n.resolveMessage(ctx, tenant, ep); err != nil {
				return err
			}
		}
	}
	return n.put(ctx, tenant, ep)
}

// resolveMessage closes the message an episode rode once no other open member
// of it remains (a group message closes with its last member).
func (n *Notifier) resolveMessage(ctx context.Context, tenant string, ep Episode) error {
	open, err := n.d.Store.List(ctx, tenant, false, Filter{State: StateOpen, Notified: []string{NoteSent}, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("secnotify: list open episodes: %w", err)
	}
	for _, o := range open {
		if o.ID != ep.ID && o.MessageID == ep.MessageID {
			return nil
		}
	}
	typ := n.types[ep.Type]
	n.d.Delivery.Resolve(tenant, Message{
		ID: ep.MessageID, Tenant: tenant, Kind: KindResolve, Severity: ep.MessageSeverity,
		Title: "Resolved: " + typ.Title, Summary: "Resolved: " + n.headline(typ, ep),
		DeviceID: ep.DeviceID, Type: ep.Type, At: ep.ResolvedAt,
	})
	n.metrics.message(KindResolve, ep.MessageSeverity)
	return nil
}

func (n *Notifier) put(ctx context.Context, tenant string, ep Episode) error {
	if err := n.d.Store.Put(ctx, tenant, ep); err != nil {
		n.metrics.storeError()
		return fmt.Errorf("secnotify: write episode: %w", err)
	}
	return nil
}

// ── the sweep ───────────────────────────────────────────────────────────────

// Run ticks until ctx is done; a failed tick is logged and retried next tick
// (§9: bounded, jittered).
func (n *Notifier) Run(ctx context.Context, every time.Duration) {
	if n == nil {
		return
	}
	if every <= 0 {
		every = DefaultTick
	}
	for {
		n.Tick(ctx)
		// #nosec G404 -- poll jitter only, not a security control.
		wait := every + time.Duration(rand.Int64N(int64(every)/10+1))
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Tick runs one sweep over every tenant: release maintenance holds, close quiet
// events, flush the gather window into messages, send a due digest, prune.
func (n *Notifier) Tick(ctx context.Context) {
	if n == nil {
		return
	}
	for _, raw := range n.d.Tenants() {
		tenant, ok := customerTenant(raw)
		if !ok {
			continue
		}
		if ctx.Err() != nil {
			return
		}
		tctx, cancel := context.WithTimeout(ctx, opTimeout)
		err := n.tickTenant(tctx, tenant)
		cancel()
		if err != nil {
			n.metrics.tickFailed()
			n.logf("error", "security notification sweep failed for a tenant — its held, pending and digest notifications wait for the next sweep",
				map[string]any{"tenant": tenant, "error": err.Error()})
		}
	}
	n.metrics.ticked(n.now())
}

func (n *Notifier) tickTenant(ctx context.Context, tenant string) error {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if err := n.releaseHolds(ctx, tenant, now); err != nil {
		return err
	}
	if err := n.closeQuietEvents(ctx, tenant, now); err != nil {
		return err
	}
	if err := n.flush(ctx, tenant, now); err != nil {
		return err
	}
	if err := n.digest(ctx, tenant, now); err != nil {
		return err
	}
	if _, err := n.d.Store.PruneResolved(ctx, tenant, now.Add(-n.cfg.RetainResolved)); err != nil {
		n.metrics.storeError()
		return fmt.Errorf("prune: %w", err)
	}
	return nil
}

// releaseHolds sends what is still failing once its maintenance window closes.
// A held one-shot event is dropped: the window was the plan.
func (n *Notifier) releaseHolds(ctx context.Context, tenant string, now time.Time) error {
	held, err := n.d.Store.List(ctx, tenant, false, Filter{State: StateOpen, Notified: []string{NoteHeld}, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("list held: %w", err)
	}
	for _, ep := range held {
		typ := n.types[ep.Type]
		if n.covered(tenant, ep, typ, now) {
			continue
		}
		if typ.Event {
			ep.State, ep.ResolvedAt, ep.Notified = StateResolved, now, NoteDropped
		} else {
			// Pending with an elapsed gather: the flush below sends it now,
			// grouped with whatever else the window left behind.
			ep.Notified, ep.PendingSince, ep.LeftBehind = NotePending, now.Add(-n.cfg.Gather), true
		}
		if err := n.put(ctx, tenant, ep); err != nil {
			return err
		}
	}
	return nil
}

// closeQuietEvents closes one-shot episodes nothing has re-reported for
// EventCloseAfter. No resolve is announced: an event has no "fixed" moment, and
// a chat "cleared" an hour after a threat hit would read as an all-clear.
func (n *Notifier) closeQuietEvents(ctx context.Context, tenant string, now time.Time) error {
	open, err := n.d.Store.List(ctx, tenant, false, Filter{State: StateOpen, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("list open: %w", err)
	}
	for _, ep := range open {
		typ := n.types[ep.Type]
		if !typ.Event || now.Sub(ep.LastSeenAt) < n.cfg.EventCloseAfter || ep.Notified == NotePending || ep.Notified == NoteHeld {
			continue
		}
		ep.State, ep.ResolvedAt = StateResolved, now
		if err := n.put(ctx, tenant, ep); err != nil {
			return err
		}
	}
	return nil
}

// outgoing is one message being assembled from pending episodes.
type outgoing struct {
	kind    string
	key     string
	members []Episode
	fold    string // fold into this already-sent fleet message instead of sending
	// prior are the still-open members an earlier send of the same advisory
	// message already carried: the message is re-sent as an UPDATE listing
	// prior + members, and only members are new.
	prior []Episode
}

// flush turns the elapsed gather window into messages: one per change, one per
// advisory, one per fleet-wide control, one per remaining episode.
func (n *Notifier) flush(ctx context.Context, tenant string, now time.Time) error {
	pending, err := n.d.Store.List(ctx, tenant, false, Filter{State: StateOpen, Notified: []string{NotePending}, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return fmt.Errorf("list pending: %w", err)
	}
	due := make([]Episode, 0, len(pending))
	for _, ep := range pending {
		if !ep.PendingSince.After(now.Add(-n.cfg.Gather)) {
			due = append(due, ep)
		}
	}
	if len(due) == 0 {
		return nil
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].OpenedAt.Equal(due[j].OpenedAt) {
			return due[i].OpenedAt.Before(due[j].OpenedAt)
		}
		return due[i].ID < due[j].ID
	})
	recentFleet, err := n.recentFleetMessages(ctx, tenant, now)
	if err != nil {
		return err
	}

	var outs []*outgoing
	groups := map[string]*outgoing{}
	var singles []Episode
	for _, ep := range due {
		if ep.GroupKey == "" {
			singles = append(singles, ep)
			continue
		}
		// An advisory groups per observation TYPE too: "exposed" (critical) and
		// "exposure not checked" (warning) devices of one advisory are two
		// honest messages with two routes, never one message that overstates
		// the unchecked devices or understates the exposed ones.
		gk := ep.GroupKey
		advisory := strings.HasPrefix(ep.GroupKey, "advisory:")
		if advisory {
			gk += "\x1f" + ep.Type
		}
		g, ok := groups[gk]
		if !ok {
			kind := KindChange
			if advisory {
				kind = KindAdvisory
			}
			g = &outgoing{kind: kind, key: ep.GroupKey}
			groups[gk] = g
			outs = append(outs, g)
		}
		g.members = append(g.members, ep)
	}
	// Fleet: the same control on FleetThreshold or more distinct devices. An
	// already-sent fleet message inside the window absorbs late arrivals.
	byControl := map[string][]Episode{}
	var controlOrder []string
	for _, ep := range singles {
		if !n.types[ep.Type].Fleet || ep.LeftBehind {
			outs = append(outs, &outgoing{kind: n.singleKind(ep), members: []Episode{ep}})
			continue
		}
		k := ep.Type + "\x1f" + ep.Control
		if _, seen := byControl[k]; !seen {
			controlOrder = append(controlOrder, k)
		}
		byControl[k] = append(byControl[k], ep)
	}
	for _, k := range controlOrder {
		eps := byControl[k]
		if msg, ok := recentFleet[k]; ok {
			outs = append(outs, &outgoing{kind: KindFleet, key: k, members: eps, fold: msg})
			continue
		}
		if distinctDevices(eps) >= n.cfg.FleetThreshold {
			outs = append(outs, &outgoing{kind: KindFleet, key: k, members: eps})
			continue
		}
		for _, ep := range eps {
			outs = append(outs, &outgoing{kind: KindSingle, members: []Episode{ep}})
		}
	}
	for _, o := range outs {
		if err := n.deliver(ctx, tenant, o, now); err != nil {
			return err
		}
	}
	return nil
}

func (n *Notifier) singleKind(ep Episode) string {
	if ep.LeftBehind {
		return KindLeftBehind
	}
	return KindSingle
}

func distinctDevices(eps []Episode) int {
	seen := map[string]bool{}
	for _, e := range eps {
		k := e.DeviceID
		if k == "" {
			k = e.Subject
		}
		seen[k] = true
	}
	return len(seen)
}

// recentFleetMessages maps a fleet key to the fleet message sent for it inside
// the fleet window.
func (n *Notifier) recentFleetMessages(ctx context.Context, tenant string, now time.Time) (map[string]string, error) {
	sent, err := n.d.Store.List(ctx, tenant, false, Filter{Notified: []string{NoteSent}, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return nil, fmt.Errorf("list sent: %w", err)
	}
	out := map[string]string{}
	for _, ep := range sent {
		if strings.HasPrefix(ep.MessageID, "snf-") && now.Sub(ep.NotifiedAt) < n.cfg.FleetWindow {
			out[ep.Type+"\x1f"+ep.Control] = ep.MessageID
		}
	}
	return out, nil
}

// deliver sends (or folds, or overflows) one assembled message and records it
// on every member.
func (n *Notifier) deliver(ctx context.Context, tenant string, o *outgoing, now time.Time) error {
	sev := SevWarning
	for _, m := range o.members {
		if m.Severity == SevCritical {
			sev = SevCritical
		}
	}
	if o.fold != "" {
		for _, m := range o.members {
			m.Notified, m.NotifiedAt, m.MessageID, m.MessageSeverity = NoteSent, now, o.fold, sev
			if err := n.put(ctx, tenant, m); err != nil {
				return err
			}
		}
		n.metrics.suppress("fleet_folded")
		return nil
	}
	if o.kind == KindAdvisory {
		prior, err := n.advisoryPrior(ctx, tenant, o)
		if err != nil {
			return err
		}
		o.prior = prior
		for _, p := range prior {
			if p.MessageSeverity == SevCritical {
				sev = SevCritical
			}
		}
	}
	if !n.budgetFor(tenant).Take(sev == SevCritical) {
		for _, m := range o.members {
			n.toDigest(&m, DigestReasonCap)
			if err := n.put(ctx, tenant, m); err != nil {
				return err
			}
		}
		n.metrics.suppress("hourly_cap")
		return nil
	}
	msg := n.compose(tenant, o, sev, now)
	if len(o.prior) > 0 {
		// Re-notify on a NEW device only (owner 2026-12-03): the same message
		// id, so the incident it opened is the one updated.
		n.d.Delivery.Update(tenant, msg)
		n.metrics.message(KindAdvisoryUpdate, sev)
	} else {
		n.d.Delivery.Fire(tenant, msg)
		n.metrics.message(o.kind, sev)
	}
	for _, m := range o.members {
		m.Notified, m.NotifiedAt, m.MessageID, m.MessageSeverity = NoteSent, now, msg.ID, sev
		if err := n.put(ctx, tenant, m); err != nil {
			return err
		}
	}
	return nil
}

// advisoryPrior returns the still-open members of an advisory message that
// was already sent for this group and type (same message id).
func (n *Notifier) advisoryPrior(ctx context.Context, tenant string, o *outgoing) ([]Episode, error) {
	typ := o.members[0].Type
	id := advisoryMessageID(tenant, o.key, typ)
	sent, err := n.d.Store.List(ctx, tenant, false, Filter{State: StateOpen, Notified: []string{NoteSent}, Limit: listLimit})
	if err != nil {
		n.metrics.storeError()
		return nil, fmt.Errorf("list sent: %w", err)
	}
	var prior []Episode
	for _, e := range sent {
		if e.GroupKey == o.key && e.Type == typ && e.MessageID == id {
			prior = append(prior, e)
		}
	}
	return prior, nil
}

// sendFlapping announces, once, that an observation is flapping. It goes to the
// chat lanes as a notice (never a page) and the episode is folded.
func (n *Notifier) sendFlapping(tenant string, typ ObservationType, ep *Episode, now time.Time) {
	ep.Notified, ep.NotifiedAt = NoteFlapping, now
	m := Message{
		ID: "snp-" + ep.ID[3:] + fmt.Sprintf("-%d", ep.Opens), Tenant: tenant, Kind: KindFlapping, Severity: ep.Severity,
		Title:    "Flapping: " + typ.Title,
		Summary:  fmt.Sprintf("Flapping: %s — it has come and gone %d times in 24 hours. Further changes are shown in Correlix and not sent.", n.headline(typ, *ep), len(ep.Flips)),
		DeviceID: ep.DeviceID, Type: ep.Type, At: now,
	}
	n.d.Delivery.Notice(tenant, m)
	n.metrics.message(KindFlapping, ep.Severity)
}
