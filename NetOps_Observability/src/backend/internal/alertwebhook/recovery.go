// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertwebhook

// recovery.go — governance policy 1 (owner, 2026-12-20) on the vmalert path:
// never resolve on silence, resolve only on a validated recovery.
//
// vmalert sends a resolved alert as soon as its rule stops matching, and a rule
// also stops matching when its series STOP: a dead exporter, a dead scrape, a
// dead collector. So a resolved notification is a claim, not a recovery. It is
// never delivered as it arrives. It is HELD, and the recovery loop probes the
// rule's recovery evidence from the shared catalogue
// (src/config/alert-recovery.json, internal/alertrecovery). The resolve is
// delivered only after alertrecovery.Decide sees RequiredClearTicks
// consecutive validated recoveries; until then the page stays open.
//
//   - A re-fire of a held alert clears the hold and pages nobody: from the
//     operator's side the alert never ended.
//   - A rule with no catalogue entry, a catalogue that failed to load, a
//     probe that does not answer: all hold (fail closed).
//   - The held set lives in memory, bounded. A restart or an eviction loses
//     holds; that leaves pages OPEN, never resolved, which is the safe side.
//     An operator resolves those by hand in the paging system.

import (
	"context"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/alertrecovery"
	"netops/backend/models"
)

// Prober runs one recovery probe (an instant PromQL query) and returns the
// label sets of the series it found.
type Prober func(ctx context.Context, query string) ([]map[string]string, error)

// RecoveryPolicy is the catalogue lookup. *alertrecovery.Catalogue satisfies
// it; a nil *Catalogue answers ModeManual for every rule.
type RecoveryPolicy interface {
	For(rule string) alertrecovery.Entry
}

// RecoveryDeps is the recovery gate's injected set.
type RecoveryDeps struct {
	// Policy is the catalogue. nil = every rule is manual: no vmalert alert
	// resolves on its own (fail closed).
	Policy RecoveryPolicy
	// Probe runs the probes. nil = every probe fails: every alert holds.
	Probe Prober
	// Interval is the recheck cadence of RunRecovery. <=0 uses
	// DefaultRecheckInterval.
	Interval time.Duration
}

const (
	// DefaultRecheckInterval matches the in-API engine's evaluation cadence,
	// so both paths need about the same time to validate a recovery.
	DefaultRecheckInterval = 30 * time.Second
	// recheckProbeBudget bounds the probes per recheck: a burst of resolves
	// costs at most this many queries, one per rule.
	recheckProbeBudget = 32
	// probeTimeout bounds one probe (§9: all IO has a timeout).
	probeTimeout = 5 * time.Second
	// maxHeld bounds the held set (§9: bounded). Past it the OLDEST hold is
	// dropped: its page stays open and is counted, never resolved.
	maxHeld = 5000
)

// heldResolve is one resolve waiting for its recovery to be validated.
type heldResolve struct {
	alert  models.Alert      // the resolve to deliver (identity ID, normalized labels)
	wire   map[string]string // the labels vmalert sent, which the probe series must match
	streak int
	since  time.Time
	reason string
}

// recoveryGate is the receiver's held set and its counters.
type recoveryGate struct {
	mu     sync.Mutex
	held   map[string]*heldResolve // by alert identity (models.Alert.ID)
	cursor int                     // rotates the probe budget across rules
}

// hold parks a resolved alert. A repeat of an already-held resolve keeps the
// existing hold, so the confirmation streak is not restarted by resends.
func (r *receiver) hold(alert models.Alert, wire map[string]string) {
	g := &r.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.held[alert.ID]; ok {
		return
	}
	now := r.now()
	g.held[alert.ID] = &heldResolve{alert: alert, wire: wire, since: now, reason: alertrecovery.ReasonRecoveryNotVerified}
	r.deps.Metrics.recordWithheld(alertrecovery.ReasonRecoveryNotVerified)
	r.log("info", "vmalert resolve held: recovery not verified yet", map[string]any{
		"alertname": alert.Rule,
		"reason":    alertrecovery.ReasonRecoveryNotVerified,
	})
	if len(g.held) > maxHeld {
		r.evictOldestLocked()
	}
	r.publishHeldLocked(now)
}

// refire clears a hold when its alert fires again. It reports whether a hold
// existed: the caller then pages nobody, because the alert never ended.
func (r *receiver) refire(id string) bool {
	g := &r.gate
	g.mu.Lock()
	defer g.mu.Unlock()
	if _, ok := g.held[id]; !ok {
		return false
	}
	delete(g.held, id)
	r.publishHeldLocked(r.now())
	return true
}

// evictOldestLocked drops the oldest hold (ties by id, so it is
// deterministic). Its page stays open. g.mu is held.
func (r *receiver) evictOldestLocked() {
	var key string
	var at time.Time
	for k, h := range r.gate.held {
		if key == "" || h.since.Before(at) || (h.since.Equal(at) && k < key) {
			key, at = k, h.since
		}
	}
	h := r.gate.held[key]
	delete(r.gate.held, key)
	r.deps.Metrics.inc(&r.deps.Metrics.heldEvicted)
	r.log("warn", "vmalert held resolve evicted: the held set is full; the page stays open and needs an operator", map[string]any{
		"alertname": h.alert.Rule,
		"held":      maxHeld,
	})
}

// publishHeldLocked refreshes the held gauges. g.mu is held.
func (r *receiver) publishHeldLocked(now time.Time) {
	var oldest time.Time
	for _, h := range r.gate.held {
		if oldest.IsZero() || h.since.Before(oldest) {
			oldest = h.since
		}
	}
	age := int64(0)
	if !oldest.IsZero() {
		age = int64(now.Sub(oldest) / time.Second)
	}
	r.deps.Metrics.setHeld(int64(len(r.gate.held)), age)
}

// recheck runs one recovery evaluation over every held resolve and delivers
// the ones that are validated. It is the loop's tick; tests call it directly.
func (r *receiver) recheck(ctx context.Context) {
	now := r.now()
	pol := r.deps.Recovery.Policy

	// 1. Which rules need a probe, in a stable order, and which of them this
	// tick can afford.
	g := &r.gate
	g.mu.Lock()
	need := map[string]string{} // rule → probe query
	modes := map[string]alertrecovery.Entry{}
	for _, h := range g.held {
		e := entryFor(pol, h.alert.Rule)
		modes[h.alert.Rule] = e
		if q := e.ProbeQuery(); q != "" {
			need[h.alert.Rule] = q
		}
	}
	rules := make([]string, 0, len(need))
	for rule := range need {
		rules = append(rules, rule)
	}
	sort.Strings(rules)
	pick := rules
	if len(rules) > recheckProbeBudget {
		start := g.cursor % len(rules)
		pick = append(append([]string{}, rules[start:]...), rules[:start]...)[:recheckProbeBudget]
		g.cursor = start + recheckProbeBudget
	}
	g.mu.Unlock()

	// 2. Probe outside the lock: a slow store must not block the webhook.
	type result struct {
		failed bool
		series []map[string]string
	}
	probed := map[string]result{}
	for _, rule := range pick {
		res := result{failed: true}
		if r.deps.Recovery.Probe != nil {
			pctx, cancel := context.WithTimeout(ctx, probeTimeout)
			series, err := r.deps.Recovery.Probe(pctx, need[rule])
			cancel()
			if err == nil {
				res = result{series: series}
			} else {
				r.log("warn", "vmalert recovery probe failed: the resolve stays held", map[string]any{
					"alertname": rule, "err": err.Error(),
				})
			}
		}
		if res.failed {
			r.deps.Metrics.recordProbe("error")
		} else {
			r.deps.Metrics.recordProbe("ok")
		}
		probed[rule] = res
	}

	// 3. Decide each hold. A hold that was released by a re-fire while the
	// probes ran is simply gone from the map.
	g.mu.Lock()
	var deliver []models.Alert
	for id, h := range g.held {
		e := modes[h.alert.Rule]
		res, ran := probed[h.alert.Rule]
		if e.Mode != alertrecovery.ModeManual && !ran {
			r.deps.Metrics.recordProbe("skipped")
		}
		v := alertrecovery.Decide(alertrecovery.Evidence{
			Mode:        e.Mode,
			Probed:      ran,
			ProbeFailed: ran && res.failed,
			Observed:    ran && !res.failed && alertrecovery.Observed(h.wire, res.series, e.Match),
			ClearStreak: h.streak,
			HeldSince:   h.since,
			Now:         now,
		})
		switch v.Action {
		case alertrecovery.ActionResolve:
			delete(g.held, id)
			// ResolvedAt stays the endsAt vmalert sent (when the condition
			// stopped); the reason records that recovery was validated.
			a := h.alert
			a.RecoveryReason = v.Reason
			deliver = append(deliver, a)
			r.deps.Metrics.recordResolution(v.Reason)
		default: // hold (keep/close cannot happen: a held alert is not firing and is never removed here)
			h.streak = v.ClearStreak
			if v.Reason != h.reason {
				h.reason = v.Reason
				r.deps.Metrics.recordWithheld(v.Reason)
			}
		}
	}
	r.publishHeldLocked(now)
	g.mu.Unlock()

	// 4. Deliver outside the lock, through the same cool-down and both legs
	// as any other alert.
	for _, a := range deliver {
		r.log("info", "vmalert resolve delivered: recovery validated", map[string]any{
			"alertname": a.Rule, "reason": a.RecoveryReason,
		})
		switch r.deliver(a, a.Labels, statusResolved) {
		case resultDispatched:
			r.deps.Metrics.inc(&r.deps.Metrics.dispatched)
		case resultSuppressed:
			r.deps.Metrics.inc(&r.deps.Metrics.suppressed)
		case resultRedelivered:
			r.deps.Metrics.inc(&r.deps.Metrics.hostRedelivered)
		}
	}
}

// entryFor is the policy lookup with the nil policy failing closed.
func entryFor(pol RecoveryPolicy, rule string) alertrecovery.Entry {
	if pol == nil {
		return alertrecovery.Entry{Rule: rule, Mode: alertrecovery.ModeManual}
	}
	return pol.For(rule)
}

// RunRecovery rechecks the held resolves every Interval until ctx ends. main
// starts it in the server's worker group.
func (x *Receiver) RunRecovery(ctx context.Context) {
	iv := x.r.deps.Recovery.Interval
	if iv <= 0 {
		iv = DefaultRecheckInterval
	}
	t := time.NewTicker(iv)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			x.r.recheck(ctx)
		}
	}
}

// HeldCount is the number of resolves currently held (for /health).
func (x *Receiver) HeldCount() int {
	x.r.gate.mu.Lock()
	defer x.r.gate.mu.Unlock()
	return len(x.r.gate.held)
}

// probeOutcomes and recovery reasons are CLOSED sets, so the labelled
// counters below cannot be driven to high cardinality by anything a notifier
// sends.
var probeOutcomes = []string{"ok", "error", "skipped"}

var resolutionReasons = []string{alertrecovery.ReasonRecoveryValidated}

var withheldReasons = []string{
	alertrecovery.ReasonRecoveryNotVerified, alertrecovery.ReasonProbeFailed,
	alertrecovery.ReasonNotObserved, alertrecovery.ReasonConfirming, alertrecovery.ReasonManual,
}

func knownReason(set []string, reason string) string {
	for _, s := range set {
		if s == reason {
			return reason
		}
	}
	return "other"
}
