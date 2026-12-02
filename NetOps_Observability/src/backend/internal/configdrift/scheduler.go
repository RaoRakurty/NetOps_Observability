// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"errors"
	"hash/fnv"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/configstore"
)

// scheduler.go — when sync checks run (target: every device's verdict at most
// one cadence old, at thousands of devices, on one box).
//
// THE SLOT. Each device owns a fixed offset inside the cadence window —
// fnv(tenant|device) mod period — so N devices spread evenly across the window
// instead of all dialling at the top of it, and the spread survives restarts
// (the offset is a hash, not a random draw). The scheduler ticks every 15 s and
// dispatches whatever is due.
//
// THE BOUNDS (§9), each counted when it bites (netops_config_sync_skipped_total):
//
//   - a fixed worker pool (default 16) — never a goroutine per device;
//   - a GLOBAL pulls-per-minute token bucket — the box and the network see a
//     ceiling, whatever the fleet size and cadence;
//   - OVERFLOW IS COUNTED, NOT QUEUED: a due device that finds no token or no
//     free worker stays due and is offered again next tick, oldest first. There
//     is no backlog queue to grow;
//   - per-device exponential backoff after a failed read (period × 2^(n-1),
//     capped), so an unreachable device stops costing a pull every window.
//
// HINTS. Hint(tenant, device, source) asks for an early check of one device (a
// syslog "configured from console", an NMS change event — the producer is PR 2).
// Hints are DEBOUNCED: the first one schedules a check Debounce (45 s) later and
// every further hint for that device before it runs is coalesced into it, so a
// burst of config-change messages costs one pull.
//
// THE SWITCH. Enabled() and Cadence() are read every tick, so turning sync off
// on the Features page, or choosing another cadence, applies within a tick.

// schedEntry is one device's place in the schedule.
type schedEntry struct {
	tenant      string
	dev         configstore.Device
	offset      time.Duration
	nextDue     time.Time
	fails       int
	lastChecked time.Time
	running     bool
	hintDue     time.Time
	hintSource  string
}

// hintEntry is a hint not yet merged into the schedule.
type hintEntry struct {
	due    time.Time
	source string
}

// job is one dispatched check.
type job struct {
	key     stateKey
	dev     configstore.Device
	tenant  string
	trigger string
}

// Run drives the scheduler until ctx is done: a fixed pool of Workers, one
// tick every Tick, a touch flush every FlushEvery, and a final flush on the way
// out so no check time is lost at shutdown.
func (s *Syncer) Run(ctx context.Context) {
	if s == nil {
		return
	}
	jobs := make(chan job, s.d.Workers)
	var wg sync.WaitGroup
	for i := 0; i < s.d.Workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range jobs {
				s.runJob(ctx, j)
			}
		}()
	}
	tick := time.NewTicker(s.d.Tick)
	flush := time.NewTicker(s.d.FlushEvery)
	defer func() {
		tick.Stop()
		flush.Stop()
		close(jobs)
		wg.Wait()
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), touchFlushTimeout)
		defer cancel()
		s.eval.FlushTouches(fctx)
	}()
	dispatch := func(j job) bool {
		select {
		case jobs <- j:
			return true
		default:
			return false
		}
	}
	s.tickOnce(ctx, dispatch)
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
			s.tickOnce(ctx, dispatch)
		case <-flush.C:
			s.eval.FlushTouches(ctx)
		}
	}
}

// runJob runs one dispatched check and reschedules its device.
func (s *Syncer) runJob(ctx context.Context, j job) {
	if ctx.Err() != nil {
		s.finish(j.key, State{}, ctx.Err())
		return
	}
	cctx, cancel := context.WithTimeout(ctx, s.d.CheckTimeout)
	st, err := s.Check(cctx, j.dev, j.tenant, j.trigger)
	cancel()
	s.finish(j.key, st, err)
}

// finish reschedules a device after its check: the next slot on success, a
// short retry when the device was busy, exponential backoff after a failure.
func (s *Syncer) finish(k stateKey, st State, err error) {
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	e, ok := s.entries[k]
	if !ok {
		return
	}
	e.running = false
	switch {
	case errors.Is(err, configstore.ErrInFlight):
		// A backup (or a manual check) holds the device; it will produce a
		// verdict itself. Try again shortly rather than a whole window later.
		e.nextDue = now.Add(2 * s.d.Tick)
		return
	case err != nil:
		e.nextDue = now.Add(s.d.Tick)
		return
	}
	e.lastChecked = now
	if st.State == StateUnknown {
		e.fails++
		e.nextDue = now.Add(s.backoff(e.fails))
		return
	}
	e.fails = 0
	e.nextDue = nextSlot(now, e.offset, s.period)
}

// backoff is period × 2^(fails-1), capped at MaxBackoff (but never below one
// period, so a failing device is never checked MORE often than a healthy one).
func (s *Syncer) backoff(fails int) time.Duration {
	d := s.period
	for i := 1; i < fails && d < s.d.MaxBackoff; i++ {
		d *= 2
	}
	if d > s.d.MaxBackoff {
		d = s.d.MaxBackoff
	}
	if d < s.period {
		d = s.period
	}
	return d
}

// slotOffset is the device's fixed place in the window.
func slotOffset(tenant, deviceID string, period time.Duration) time.Duration {
	if period <= 0 {
		return 0
	}
	h := fnv.New64a()
	_, _ = h.Write([]byte(tenant + "|" + deviceID))  // hash.Hash.Write never returns an error
	return time.Duration(h.Sum64() % uint64(period)) // #nosec G115 -- period is a positive cadence, well inside int64
}

// nextSlot is the first instant strictly after now at which the device's slot
// comes round.
func nextSlot(now time.Time, offset, period time.Duration) time.Time {
	if period <= 0 {
		return now
	}
	t := now.Truncate(period).Add(offset)
	for !t.After(now) {
		t = t.Add(period)
	}
	return t
}

// tickOnce runs ONE scheduling pass. dispatch hands a job to a worker without
// blocking and reports whether a worker took it. Exposed to tests through this
// seam so the bounds can be proven without real time.
func (s *Syncer) tickOnce(ctx context.Context, dispatch func(job) bool) (dispatched int) {
	now := s.now()
	if !s.d.Enabled() {
		s.eval.deps.SyncMetrics.SetQueue(0, 0)
		return 0
	}
	period := normalizeCadence(s.d.Cadence())

	// The eligible set, read OUTSIDE the lock (it calls into the inventory).
	eligible := []eligibleDevice{}
	for _, t := range s.d.Tenants() {
		if ctx.Err() != nil {
			return 0
		}
		nt := NormTenant(t)
		for _, d := range s.d.Devices(nt) {
			if d.ID != "" {
				eligible = append(eligible, eligibleDevice{nt, d})
			}
		}
	}
	s.seedLastChecked(ctx, eligible)

	s.mu.Lock()
	if s.started.IsZero() {
		s.started = now
	}
	if period != s.period {
		// A new cadence re-slots every device into the new window.
		s.period = period
		for k, e := range s.entries {
			e.offset = slotOffset(k.tenant, k.device, period)
			if !e.running {
				e.nextDue = nextSlot(now, e.offset, period)
			}
		}
	}
	s.refillLocked(now)

	present := make(map[stateKey]bool, len(eligible))
	for _, r := range eligible {
		k := stateKey{r.tenant, r.dev.ID}
		present[k] = true
		e, ok := s.entries[k]
		if !ok {
			e = &schedEntry{tenant: r.tenant, offset: slotOffset(r.tenant, r.dev.ID, period),
				lastChecked: s.seen[k]}
			e.nextDue = nextSlot(now, e.offset, period)
			s.entries[k] = e
			delete(s.seen, k)
		}
		e.dev = r.dev
	}
	gone := []stateKey{}
	for k := range s.entries {
		if !present[k] {
			gone = append(gone, k)
			delete(s.entries, k)
		}
	}
	s.mergeHintsLocked()

	due := make([]*schedEntry, 0)
	dueKeys := map[*schedEntry]stateKey{}
	for k, e := range s.entries {
		if !e.running && !e.nextDue.After(now) {
			due = append(due, e)
			dueKeys[e] = k
		}
	}
	sort.Slice(due, func(i, j int) bool {
		if !due[i].nextDue.Equal(due[j].nextDue) {
			return due[i].nextDue.Before(due[j].nextDue)
		}
		return dueKeys[due[i]].device < dueKeys[due[j]].device
	})
	backlog := 0
	for _, e := range due {
		if s.tokens < 1 {
			s.eval.deps.SyncMetrics.Skip("budget")
			backlog++
			continue
		}
		trigger := configstore.TriggerScheduled
		if !e.hintDue.IsZero() && !e.hintDue.After(now) {
			trigger = "hint:" + e.hintSource
		}
		if !dispatch(job{key: dueKeys[e], dev: e.dev, tenant: e.tenant, trigger: trigger}) {
			s.eval.deps.SyncMetrics.Skip("queue_full")
			backlog++
			continue
		}
		s.tokens--
		e.running = true
		e.hintDue, e.hintSource = time.Time{}, ""
		dispatched++
	}
	oldest := 0.0
	for _, e := range s.entries {
		ref := e.lastChecked
		if ref.IsZero() {
			ref = s.started
		}
		if age := now.Sub(ref).Seconds(); age > oldest {
			oldest = age
		}
	}
	s.mu.Unlock()

	s.eval.deps.SyncMetrics.SetQueue(backlog, oldest)
	if s.d.Exists != nil {
		for _, k := range gone {
			if !s.d.Exists(k.device) {
				s.eval.ForgetDevice(ctx, k.tenant, k.device)
			}
		}
	}
	return dispatched
}

// refillLocked tops the token bucket up for the time since the last refill,
// never above one minute's budget.
func (s *Syncer) refillLocked(now time.Time) {
	limit := float64(s.d.PullsPerMinute)
	if !s.refill.IsZero() {
		s.tokens += now.Sub(s.refill).Minutes() * limit
	}
	if s.tokens > limit {
		s.tokens = limit
	}
	s.refill = now
}

// eligibleDevice is one device the inventory offers for a check this tick.
type eligibleDevice struct {
	tenant string
	dev    configstore.Device
}

// maxSeedPages bounds the one-time last_checked_at load per tenant (§9).
const maxSeedPages = 200

// seedLastChecked loads each newly seen tenant's last_checked_at ONCE (paged,
// bounded), so the oldest-verdict gauge is honest from the first tick after a
// restart rather than counting from the restart.
func (s *Syncer) seedLastChecked(ctx context.Context, eligible []eligibleDevice) {
	todo := []string{}
	s.mu.Lock()
	for _, r := range eligible {
		if !s.seeded[r.tenant] {
			s.seeded[r.tenant] = true
			todo = append(todo, r.tenant)
		}
	}
	s.mu.Unlock()
	for _, t := range todo {
		cursor := ""
		for page := 0; page < maxSeedPages; page++ {
			rows, next, _, err := s.eval.deps.Store.List(ctx, Principal{Tenant: t}, "", cursor, MaxListLimit)
			if err != nil {
				s.eval.deps.LogWarn("previous check times could not be loaded; the oldest-verdict age counts from now", map[string]any{
					"tenant": configstore.Seg(t), "error": s.eval.deps.Scrub(err.Error())})
				break
			}
			s.mu.Lock()
			for _, st := range rows {
				k := stateKey{t, st.DeviceID}
				at := s.eval.overlay(st).LastCheckedAt
				if e, ok := s.entries[k]; ok {
					if at.After(e.lastChecked) {
						e.lastChecked = at
					}
					continue
				}
				s.seen[k] = at
			}
			s.mu.Unlock()
			if next == "" {
				break
			}
			cursor = next
		}
	}
}

// Hint asks for an early check of one device. It returns whether the hint was
// accepted (a new check scheduled) — false when it was coalesced into one
// already pending, ignored (sync off) or dropped (the bound).
func (s *Syncer) Hint(tenant, deviceID, source string) bool {
	if s == nil {
		return false
	}
	src := boundSource(source)
	m := s.eval.deps.SyncMetrics
	if deviceID == "" || !s.d.Enabled() {
		m.Hint(src, "ignored")
		return false
	}
	k := stateKey{NormTenant(tenant), deviceID}
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, pending := s.hints[k]; pending {
		m.Hint(src, "coalesced")
		return false
	}
	if e, ok := s.entries[k]; ok && (!e.hintDue.IsZero() || e.running) {
		m.Hint(src, "coalesced")
		return false
	}
	if len(s.hints) >= maxPendingHints {
		m.Hint(src, "dropped")
		return false
	}
	s.hints[k] = hintEntry{due: now.Add(s.d.Debounce), source: src}
	m.Hint(src, "accepted")
	return true
}

// mergeHintsLocked moves pending hints into the schedule. A hint for a device
// that is not (or no longer) eligible is ignored and counted.
func (s *Syncer) mergeHintsLocked() {
	for k, h := range s.hints {
		e, ok := s.entries[k]
		if !ok {
			s.eval.deps.SyncMetrics.Hint(h.source, "ignored")
			delete(s.hints, k)
			continue
		}
		e.hintDue, e.hintSource = h.due, h.source
		if h.due.Before(e.nextDue) && !e.running {
			e.nextDue = h.due
		}
		delete(s.hints, k)
	}
}

// ── cadence ─────────────────────────────────────────────────────────────────

// normalizeCadence maps any configured period onto the closed set, so a bad
// stored value can never mean "check every millisecond".
func normalizeCadence(d time.Duration) time.Duration {
	for _, m := range AllowedCadenceMinutes {
		if d == time.Duration(m)*time.Minute {
			return d
		}
	}
	return time.Duration(DefaultCadenceMinutes) * time.Minute
}
