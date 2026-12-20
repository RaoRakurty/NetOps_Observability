// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alerts

import (
	"fmt"
	"io"
	"log"
	"sort"
	"time"

	"netops/backend/internal/alertrecovery"
	"netops/backend/models"
)

// Governance policy 1 (owner, 2026-12-20): an open alert resolves only after
// its recovery is validated. A rule that stops returning an alert's series
// has either cleared or lost its data, and the evaluation alone cannot tell
// which. Before this, the engine resolved on any empty result; one effect was
// that the tracker-368 site fold in DeviceUnreachable resolved the alerts of
// every device at a dark site.
//
// Now an alert that drops out of its rule's result is decided by
// alertrecovery.Decide, from its rule's catalogue entry and that entry's
// probe. A held alert stays in the active set with State "unverified", so it
// sends nothing, keeps its notified record and its episode, and a re-fire
// does not page again. Only a validated recovery (or the rule being deleted)
// reaches the resolution leg.

// recoveryProbeBudget bounds the recovery probes one tick may run (§9). A
// probe is one instant query per RULE that lost alerts this tick, so a storm
// of a thousand vanishing alerts across a few rules is a few queries. A rule
// past the budget holds its alerts this tick (probe_failed) and is probed on
// a later one.
const recoveryProbeBudget = 32

// The alert states, as models.Alert.State carries them.
const (
	stateFiring     = string(alertrecovery.StateFiring)
	stateUnverified = string(alertrecovery.StateUnverified)
)

// Probe outcomes, for netops_alert_recovery_probe_total{outcome}.
const (
	probeOK      = "ok"
	probeError   = "error"
	probeSkipped = "skipped"
)

// recoveryState is the engine's recovery bookkeeping. Guarded by Engine.mu.
type recoveryState struct {
	catalogue *alertrecovery.Catalogue
	loadError string
	loaded    bool
	// clearStreak carries each held alert's consecutive validated clear ticks
	// into the next tick. In memory only: a restart restarts the
	// confirmation, which can only delay a resolve, never cause one.
	clearStreak map[string]int
	// probeCursor rotates where the per-tick budget starts, so rules past the
	// budget are not starved tick after tick.
	probeCursor int
	resolutions map[string]uint64 // reason → count
	withheld    map[string]uint64 // reason → holds started (or re-reasoned)
	probes      map[string]uint64 // outcome → count
}

// SetRecoveryCatalogue installs the per-rule recovery catalogue. A nil
// catalogue, or a load error, leaves every rule manual: nothing resolves
// automatically until it is fixed (fail closed). Call it before Start.
func (e *Engine) SetRecoveryCatalogue(c *alertrecovery.Catalogue, loadErr error) {
	e.mu.Lock()
	e.rec.catalogue = c
	e.rec.loaded = c != nil && loadErr == nil
	e.rec.loadError = ""
	if loadErr != nil {
		e.rec.catalogue = nil
		e.rec.loadError = loadErr.Error()
	}
	e.mu.Unlock()
	if loadErr != nil {
		log.Printf("alerts: recovery catalogue FAILED to load: %v — every rule is manual: an alert that stops matching stays open until an operator resolves it", loadErr)
	}
}

// RecoveryStats is a plain copy of the recovery counters for /metrics.
type RecoveryStats struct {
	CatalogueLoaded         bool
	CatalogueRules          int
	CatalogueError          string
	Unverified              int
	OldestUnverifiedSeconds float64
	Resolutions             map[string]uint64
	Withheld                map[string]uint64
	Probes                  map[string]uint64
}

// RecoveryStats reports the recovery counters and the current holds.
func (e *Engine) RecoveryStats() RecoveryStats {
	now := e.now().UTC()
	e.mu.RLock()
	defer e.mu.RUnlock()
	st := RecoveryStats{
		CatalogueLoaded: e.rec.loaded,
		CatalogueRules:  len(e.rec.catalogue.Rules()),
		CatalogueError:  e.rec.loadError,
		Resolutions:     copyCounts(e.rec.resolutions),
		Withheld:        copyCounts(e.rec.withheld),
		Probes:          copyCounts(e.rec.probes),
	}
	for _, a := range e.active {
		if a.State != stateUnverified {
			continue
		}
		st.Unverified++
		if a.UnobservedSince != nil {
			if age := now.Sub(*a.UnobservedSince).Seconds(); age > st.OldestUnverifiedSeconds {
				st.OldestUnverifiedSeconds = age
			}
		}
	}
	return st
}

func copyCounts(m map[string]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func bump(m *map[string]uint64, k string, n uint64) {
	if n == 0 {
		return
	}
	if *m == nil {
		*m = make(map[string]uint64)
	}
	(*m)[k] += n
}

// applyRecovery decides every alert that was active last tick and is not in
// next. It writes held and still-matching alerts back into next. An alert
// left out of next goes to the resolution leg, which happens only for a
// validated recovery or a deleted rule.
//
// matched is the tick's pending set: every alert id whose series matched
// this tick, whether or not its `for` was satisfied again. The alerts of a
// rule that did not evaluate were already carried into next unchanged, so
// they are never decided on an unknown.
func (e *Engine) applyRecovery(rules []Rule, prev, next map[string]models.Alert, matched map[string]time.Time, now time.Time) {
	live := make(map[string]bool, len(rules))
	for _, r := range rules {
		live[r.Name] = true
	}
	e.mu.RLock()
	cat := e.rec.catalogue
	prevStreak := e.rec.clearStreak
	cursor := e.rec.probeCursor
	e.mu.RUnlock()

	type probeResult struct {
		ran, failed bool
		series      []map[string]string
	}
	streaks := map[string]int{}
	var resolved, withheld, probeOut map[string]uint64

	// Pass 1: the open alerts to decide, and their evidence short of the probe.
	type pendingDecision struct {
		id    string
		a     models.Alert
		ev    alertrecovery.Evidence
		entry alertrecovery.Entry
	}
	var todo []pendingDecision
	needProbe := map[string]string{} // rule → probe query
	ids := make([]string, 0, len(prev))
	for id := range prev {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		a := prev[id]
		if _, still := next[id]; still {
			continue // firing, or carried unchanged by an evaluation failure
		}
		ev := alertrecovery.Evidence{Now: now, ClearStreak: prevStreak[id]}
		if a.UnobservedSince != nil {
			ev.HeldSince = *a.UnobservedSince
		}
		_, ev.Firing = matched[id]
		ev.Removed = !live[a.Rule] || (a.DeviceID != "" && e.DeviceRemoved != nil && e.DeviceRemoved(a.DeviceID))
		entry := cat.For(a.Rule)
		ev.Mode = entry.Mode
		if q := entry.ProbeQuery(); q != "" && !ev.Firing && !ev.Removed {
			needProbe[a.Rule] = q
		}
		todo = append(todo, pendingDecision{id: id, a: a, ev: ev, entry: entry})
	}

	// Pass 2: one probe per rule, within the budget. The start rotates each
	// tick, so a rule past the budget is reached on a later tick.
	order := make([]string, 0, len(needProbe))
	for r := range needProbe {
		order = append(order, r)
	}
	sort.Strings(order)
	probes := make(map[string]probeResult, len(order))
	if n := len(order); n > 0 {
		start := cursor % n
		for i := 0; i < n; i++ {
			r := order[(start+i)%n]
			if i >= recoveryProbeBudget {
				bump(&probeOut, probeSkipped, 1)
				probes[r] = probeResult{}
				continue
			}
			samples, err := e.probeFn(Rule{Name: r + " (recovery probe)", Expr: needProbe[r]})
			p := probeResult{ran: true, failed: err != nil}
			if err != nil {
				bump(&probeOut, probeError, 1)
			} else {
				bump(&probeOut, probeOK, 1)
				for _, s := range samples {
					p.series = append(p.series, s.Labels)
				}
			}
			probes[r] = p
		}
		cursor = start + recoveryProbeBudget
	}

	// Pass 3: decide.
	for _, d := range todo {
		id, a, ev, entry := d.id, d.a, d.ev, d.entry
		if p, ok := probes[a.Rule]; ok {
			ev.Probed, ev.ProbeFailed = p.ran, p.failed
			ev.Observed = alertrecovery.Observed(a.Labels, p.series, entry.Match)
		}
		v := alertrecovery.Decide(ev)
		switch v.Action {
		case alertrecovery.ActionKeep:
			// Matching again, its `for` not yet re-satisfied: an OPEN alert
			// whose condition holds is firing. Same alert, same page.
			cur := a
			cur.State = stateFiring
			cur.UnobservedSince, cur.RecoveryReason = nil, ""
			next[id] = cur
		case alertrecovery.ActionHold:
			h := a
			h.State = stateUnverified
			since := v.HeldSince
			h.UnobservedSince = &since
			h.RecoveryReason = v.Reason
			next[id] = h
			if v.ClearStreak > 0 {
				streaks[id] = v.ClearStreak
			}
			// Counted when a hold starts or its reason changes, not on every
			// tick it lasts.
			if a.State != stateUnverified || a.RecoveryReason != v.Reason {
				bump(&withheld, v.Reason, 1)
			}
		default: // resolve, close: the resolution leg sends it
			bump(&resolved, v.Reason, 1)
		}
	}
	e.mu.Lock()
	e.rec.clearStreak = streaks
	e.rec.probeCursor = cursor
	for k, n := range resolved {
		bump(&e.rec.resolutions, k, n)
	}
	for k, n := range withheld {
		bump(&e.rec.withheld, k, n)
	}
	for k, n := range probeOut {
		bump(&e.rec.probes, k, n)
	}
	e.mu.Unlock()
}

// metricReasons are written as zeros when they have not happened, so each
// series exists from the first scrape and a vanished series means a scrape
// failure, never "none yet".
var (
	metricResolveReasons  = []string{alertrecovery.ReasonRecoveryValidated, alertrecovery.ReasonNotMonitored}
	metricWithheldReasons = []string{alertrecovery.ReasonNotObserved, alertrecovery.ReasonProbeFailed, alertrecovery.ReasonConfirming, alertrecovery.ReasonManual}
	metricProbeOutcomes   = []string{probeOK, probeError, probeSkipped}
)

// WriteRecoveryMetrics writes the engine's recovery metrics in the
// Prometheus text format, labelled path="engine".
func (e *Engine) WriteRecoveryMetrics(w io.Writer) error {
	st := e.RecoveryStats()
	loaded := 0
	if st.CatalogueLoaded {
		loaded = 1
	}
	var err error
	p := func(format string, a ...any) {
		if err == nil {
			_, err = fmt.Fprintf(w, format, a...)
		}
	}
	p("# HELP netops_alert_recovery_catalogue_loaded Whether the alert recovery catalogue loaded (0 = every rule is manual: nothing resolves automatically).\n")
	p("# TYPE netops_alert_recovery_catalogue_loaded gauge\n")
	p("netops_alert_recovery_catalogue_loaded %d\n", loaded)
	p("# HELP netops_alert_recovery_catalogue_rules Rules declared in the alert recovery catalogue.\n")
	p("# TYPE netops_alert_recovery_catalogue_rules gauge\n")
	p("netops_alert_recovery_catalogue_rules %d\n", st.CatalogueRules)
	p("# HELP netops_alert_unverified Open alerts no longer observed whose recovery is not verified (held, nothing sent).\n")
	p("# TYPE netops_alert_unverified gauge\n")
	p("netops_alert_unverified{path=\"engine\"} %d\n", st.Unverified)
	p("# HELP netops_alert_unverified_oldest_seconds Age of the oldest held alert.\n")
	p("# TYPE netops_alert_unverified_oldest_seconds gauge\n")
	p("netops_alert_unverified_oldest_seconds{path=\"engine\"} %g\n", st.OldestUnverifiedSeconds)
	p("# HELP netops_alert_resolutions_total Alerts ended, by reason: recovery_validated, or no_longer_monitored (rule or device deleted; not a recovery).\n")
	p("# TYPE netops_alert_resolutions_total counter\n")
	for _, r := range metricResolveReasons {
		p("netops_alert_resolutions_total{path=\"engine\",reason=%q} %d\n", r, st.Resolutions[r])
	}
	p("# HELP netops_alert_resolve_withheld_total Holds started (or changed reason): an alert left its rule's result but its recovery was not validated.\n")
	p("# TYPE netops_alert_resolve_withheld_total counter\n")
	for _, r := range metricWithheldReasons {
		p("netops_alert_resolve_withheld_total{path=\"engine\",reason=%q} %d\n", r, st.Withheld[r])
	}
	p("# HELP netops_alert_recovery_probe_total Recovery probes by outcome (skipped = past the per-tick budget).\n")
	p("# TYPE netops_alert_recovery_probe_total counter\n")
	for _, o := range metricProbeOutcomes {
		p("netops_alert_recovery_probe_total{outcome=%q} %d\n", o, st.Probes[o])
	}
	return err
}
