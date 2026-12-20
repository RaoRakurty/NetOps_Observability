// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alerts

import (
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/alertrecovery"
	"netops/backend/models"
	"netops/backend/notify"
)

// recoveryRig is an engine with a fake evaluator whose firing devices the
// test sets, a fake clock, a dispatcher with a resolve-capable channel, and
// a transition log.
type recoveryRig struct {
	e      *Engine
	clock  *fakeClock
	ch     *fakeResolveChannel
	d      *notify.Dispatcher
	mu     sync.Mutex
	firing map[string][]string // rule → firing devices
	trans  []string
}

func newRecoveryRig(t *testing.T) *recoveryRig {
	t.Helper()
	r := &recoveryRig{firing: map[string][]string{}, ch: &fakeResolveChannel{}, d: notify.NewDispatcher()}
	r.d.Register(r.ch)
	t.Cleanup(r.d.Close)
	r.clock = &fakeClock{t: time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)}
	r.e = NewEngine("", r.d)
	r.e.now = r.clock.now
	r.e.evalFn = func(rule Rule) ([]Sample, error) {
		r.mu.Lock()
		defer r.mu.Unlock()
		var out []Sample
		for _, d := range r.firing[rule.Name] {
			out = append(out, Sample{Labels: map[string]string{"device": d}, Value: 1})
		}
		return out, nil
	}
	r.e.OnTransition = func(a models.Alert, f bool) {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.trans = append(r.trans, fmt.Sprintf("%s:%v", a.ID, f))
	}
	return r
}

func (r *recoveryRig) fire(rule string, devices ...string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.firing[rule] = devices
}

func (r *recoveryRig) tick() {
	r.e.evaluateAll()
	r.clock.advance(30 * time.Second)
}

// counts waits briefly for the async dispatcher, then reports sent/resolved.
func (r *recoveryRig) counts(t *testing.T, sent, resolved int) {
	t.Helper()
	for i := 0; i < 100; i++ {
		r.ch.mu.Lock()
		s, z := len(r.ch.sent), len(r.ch.resolved)
		r.ch.mu.Unlock()
		if s == sent && z == resolved {
			time.Sleep(20 * time.Millisecond) // and nothing more arrives
			r.ch.mu.Lock()
			s, z = len(r.ch.sent), len(r.ch.resolved)
			r.ch.mu.Unlock()
			if s == sent && z == resolved {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	r.ch.mu.Lock()
	defer r.ch.mu.Unlock()
	t.Fatalf("want sent=%d resolved=%d, got sent=%v resolved=%v", sent, resolved, r.ch.sent, r.ch.resolved)
}

func (r *recoveryRig) only(t *testing.T) models.Alert {
	t.Helper()
	a := r.e.Active()
	if len(a) != 1 {
		t.Fatalf("want one active alert, got %+v", a)
	}
	return a[0]
}

// Missing evidence: with no catalogue every rule is manual. A vanished alert
// is held, unverified, forever; nothing is sent; the episode stays open.
func TestVanishedAlertWithNoCatalogueIsHeldForever(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90", Severity: "warning"})
	r.fire("HighCPU", "leaf1")
	r.tick()
	r.counts(t, 1, 0)
	r.fire("HighCPU")
	start := r.clock.now()
	for i := 0; i < 20; i++ {
		r.tick()
	}
	a := r.only(t)
	if a.State != stateUnverified || a.RecoveryReason != alertrecovery.ReasonManual {
		t.Fatalf("held as manual: %+v", a)
	}
	if a.UnobservedSince == nil || !a.UnobservedSince.Equal(start) {
		t.Fatalf("held since the first tick it was missing (%v): %v", start, a.UnobservedSince)
	}
	r.counts(t, 1, 0)
	if len(r.trans) != 1 {
		t.Fatalf("a hold is not a transition: %v", r.trans)
	}
	st := r.e.RecoveryStats()
	if st.CatalogueLoaded || st.Unverified != 1 || st.Withheld[alertrecovery.ReasonManual] != 1 {
		t.Fatalf("stats: %+v", st)
	}
	if st.OldestUnverifiedSeconds < 9*30 {
		t.Fatalf("oldest hold age: %v", st.OldestUnverifiedSeconds)
	}
	if h := r.e.Health(); h["recovery_catalogue_loaded"] != false {
		t.Fatalf("health must say the catalogue is not loaded: %v", h)
	}
}

// Positive: present twice → resolves once, with the same id it fired.
// Negative: the subject absent, or only a sibling present, holds.
func TestPresenceValidatesOnlyTheSameSubject(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90", Severity: "warning"})
	p := validatedRecovery(t, r.e, []string{"HighCPU"}, "leaf2") // a SIBLING reports
	r.fire("HighCPU", "leaf1")
	r.tick()
	r.fire("HighCPU")
	for i := 0; i < 5; i++ {
		r.tick()
	}
	if a := r.only(t); a.RecoveryReason != alertrecovery.ReasonNotObserved {
		t.Fatalf("a sibling must not prove recovery: %+v", a)
	}
	r.counts(t, 1, 0)
	p.set("leaf1", "leaf2")
	r.tick()
	if a := r.only(t); a.RecoveryReason != alertrecovery.ReasonConfirming {
		t.Fatalf("one observed tick confirms, not resolves: %+v", a)
	}
	r.tick()
	if n := len(r.e.Active()); n != 0 {
		t.Fatalf("validated twice → resolved, got %d active", n)
	}
	r.counts(t, 1, 1)
	st := r.e.RecoveryStats()
	if st.Resolutions[alertrecovery.ReasonRecoveryValidated] != 1 || st.Unverified != 0 {
		t.Fatalf("stats: %+v", st)
	}
	r.tick()
	r.counts(t, 1, 1)
}

// A gap during the confirmation restarts it: present, absent, present is
// one clear tick, not two.
func TestConfirmationRestartsOnAGap(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
	p := validatedRecovery(t, r.e, []string{"HighCPU"}, "leaf1")
	r.fire("HighCPU", "leaf1")
	r.tick()
	r.fire("HighCPU")
	r.tick() // observed: 1
	if got := r.e.rec.clearStreak["HighCPU|device=leaf1"]; got != 1 {
		t.Fatalf("one observed tick carries a streak of 1, got %d", got)
	}
	p.set()
	r.tick() // gap: 0
	p.set("leaf1")
	r.tick() // observed: 1
	if n := len(r.e.Active()); n != 1 {
		t.Fatal("a gap must restart the confirmation")
	}
	r.tick() // observed: 2 → resolve
	if n := len(r.e.Active()); n != 0 {
		t.Fatal("two consecutive observations resolve")
	}
}

// Missing evidence: a probe that errors holds; the recovery then validates.
func TestProbeErrorHolds(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
	p := validatedRecovery(t, r.e, []string{"HighCPU"}, "leaf1")
	r.fire("HighCPU", "leaf1")
	r.tick()
	r.fire("HighCPU")
	p.mu.Lock()
	p.err = errors.New("victoria 503")
	p.mu.Unlock()
	for i := 0; i < 3; i++ {
		r.tick()
	}
	if a := r.only(t); a.RecoveryReason != alertrecovery.ReasonProbeFailed {
		t.Fatalf("held on a failed probe: %+v", a)
	}
	if st := r.e.RecoveryStats(); st.Probes[probeError] != 3 || st.Withheld[alertrecovery.ReasonProbeFailed] != 1 {
		t.Fatalf("stats: %+v", st)
	}
	p.set("leaf1")
	r.tick()
	r.tick()
	if n := len(r.e.Active()); n != 0 {
		t.Fatal("recovered after the probe answered twice")
	}
}

// Contradictory: the probe would say recovered but the rule still matches.
// Firing wins, and no probe is spent on a matching alert.
func TestFiringAlertIsNeverProbed(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
	p := validatedRecovery(t, r.e, []string{"HighCPU"}, "leaf1")
	r.fire("HighCPU", "leaf1")
	for i := 0; i < 5; i++ {
		r.tick()
	}
	if p.calls != 0 {
		t.Fatalf("probed a firing alert %d times", p.calls)
	}
	if a := r.only(t); a.State != stateFiring {
		t.Fatalf("still firing: %+v", a)
	}
}

// A held alert that matches again is firing again: same alert, no new page,
// no transition, even before its `for` is re-satisfied.
func TestHeldAlertRefiresWithoutANewPage(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90", For: 2 * time.Minute})
	p := validatedRecovery(t, r.e, []string{"HighCPU"}) // nobody reports: holds
	r.fire("HighCPU", "leaf1")
	for i := 0; i < 5; i++ {
		r.tick()
	}
	fired := r.only(t).FiredAt
	r.counts(t, 1, 0)
	r.fire("HighCPU")
	r.tick()
	r.tick()
	if a := r.only(t); a.State != stateUnverified {
		t.Fatalf("held: %+v", a)
	}
	r.fire("HighCPU", "leaf1")
	calls := p.calls
	r.tick() // matching again, `for` restarted
	if p.calls != calls {
		t.Fatal("an alert matching again is not probed")
	}
	a := r.only(t)
	if a.State != stateFiring || a.UnobservedSince != nil || a.RecoveryReason != "" || !a.FiredAt.Equal(fired) {
		t.Fatalf("an open alert matching again is the same alert, firing: %+v", a)
	}
	for i := 0; i < 5; i++ {
		r.tick() // `for` satisfied again: still the same alert
	}
	if a := r.only(t); !a.FiredAt.Equal(fired) {
		t.Fatalf("fire time kept: %+v", a)
	}
	r.counts(t, 1, 0)
	if len(r.trans) != 1 {
		t.Fatalf("no transitions after the first fire: %v", r.trans)
	}
}

// A rule failing to evaluate keeps a held alert held and restarts the
// confirmation.
func TestEvalFailureKeepsTheHoldAndRestartsConfirmation(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
	validatedRecovery(t, r.e, []string{"HighCPU"}, "leaf1")
	r.fire("HighCPU", "leaf1")
	r.tick()
	r.fire("HighCPU")
	r.tick() // observed once
	good := r.e.evalFn
	r.e.evalFn = func(Rule) ([]Sample, error) { return nil, errors.New("victoria down") }
	r.tick()
	if a := r.only(t); a.State != stateUnverified {
		t.Fatalf("still held through an evaluation failure: %+v", a)
	}
	r.e.evalFn = good
	r.tick() // observed once again, not twice
	if n := len(r.e.Active()); n != 1 {
		t.Fatal("an evaluation failure is a gap: the confirmation restarts")
	}
	r.tick()
	if n := len(r.e.Active()); n != 0 {
		t.Fatal("then two clean observations resolve")
	}
}

// A deleted rule, or a device that left inventory, ends the alert as
// no_longer_monitored: the resolve goes out, and the reason is not recovery.
func TestRemovedRuleOrDeviceClosesNotRecovers(t *testing.T) {
	t.Run("rule deleted", func(t *testing.T) {
		r := newRecoveryRig(t)
		r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
		r.fire("HighCPU", "leaf1")
		r.tick()
		r.fire("HighCPU")
		r.tick() // held (manual)
		r.e.RemoveRule("HighCPU")
		r.tick()
		if n := len(r.e.Active()); n != 0 {
			t.Fatal("a deleted rule's alert ends")
		}
		r.counts(t, 1, 1)
		if st := r.e.RecoveryStats(); st.Resolutions[alertrecovery.ReasonNotMonitored] != 1 || st.Resolutions[alertrecovery.ReasonRecoveryValidated] != 0 {
			t.Fatalf("stats: %+v", st)
		}
	})
	t.Run("device deleted", func(t *testing.T) {
		r := newRecoveryRig(t)
		gone := map[string]bool{}
		r.e.DeviceRemoved = func(id string) bool { return gone[id] }
		r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
		r.fire("HighCPU", "leaf1", "leaf2")
		r.tick()
		r.fire("HighCPU")
		r.tick()
		gone["leaf1"] = true
		r.tick()
		a := r.only(t)
		if a.DeviceID != "leaf2" || a.State != stateUnverified {
			t.Fatalf("only the deleted device's alert ends: %+v", a)
		}
		r.counts(t, 2, 1)
	})
}

// Storm: a thousand alerts of one rule vanish at once. One probe, nothing
// sent, all held.
func TestStormOfVanishingAlertsCostsOneProbe(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "DeviceUnreachable", Expr: "up == 0"})
	p := validatedRecovery(t, r.e, []string{"DeviceUnreachable"})
	var devs []string
	for i := 0; i < 1000; i++ {
		devs = append(devs, fmt.Sprintf("d%04d", i))
	}
	r.fire("DeviceUnreachable", devs...)
	r.tick()
	r.counts(t, 1000, 0)
	r.fire("DeviceUnreachable")
	r.tick()
	if p.calls != 1 {
		t.Fatalf("one probe per rule per tick, got %d", p.calls)
	}
	if st := r.e.RecoveryStats(); st.Unverified != 1000 {
		t.Fatalf("all held: %+v", st)
	}
	r.counts(t, 1000, 0)
}

// The probe budget: rules past it hold this tick and are reached later,
// because the budget's start rotates.
func TestProbeBudgetRotates(t *testing.T) {
	r := newRecoveryRig(t)
	var rules []string
	for i := 0; i < recoveryProbeBudget+8; i++ {
		n := fmt.Sprintf("R%02d", i)
		rules = append(rules, n)
		r.e.AddRule(Rule{Name: n, Expr: "x"})
		r.fire(n, "leaf1")
	}
	validatedRecovery(t, r.e, rules, "leaf1")
	r.tick()
	for _, n := range rules {
		r.fire(n)
	}
	r.tick()
	st := r.e.RecoveryStats()
	if st.Probes[probeOK] != recoveryProbeBudget || st.Probes[probeSkipped] != 8 {
		t.Fatalf("first tick: %+v", st.Probes)
	}
	// Each rule needs two observed ticks; with rotation every rule gets them.
	for i := 0; i < 8; i++ {
		r.tick()
	}
	if n := len(r.e.Active()); n != 0 {
		t.Fatalf("rotation must reach every rule: %d still held", n)
	}
}

// A restart with a held alert: the restored record is firing as filed; the
// next tick holds it again. A restart never resolves anything.
func TestRestartWithHeldAlertHoldsAgain(t *testing.T) {
	path := t.TempDir() + "/state.json"
	t0 := time.Date(2026, 12, 20, 4, 0, 0, 0, time.UTC)
	firing := true
	eval := func(Rule) ([]Sample, error) {
		if !firing {
			return nil, nil
		}
		return []Sample{{Labels: map[string]string{"device": "spine1"}, Value: 1}}, nil
	}
	rule := Rule{Name: "DeviceUnreachable", Expr: "x > 0", Severity: "critical"}
	r1, _ := newNotifyRig(t, path, t0, eval)
	defer r1.d.Close()
	r1.e.AddRule(rule)
	r1.e.evaluateAll()
	r1.waitFor(t, "the fire", func() bool { return len(r1.ch.sent) == 1 })
	firing = false
	r1.e.evaluateAll() // held (no catalogue: manual)

	r2, restored := newNotifyRig(t, path, t0.Add(time.Hour), eval)
	defer r2.d.Close()
	if restored != 1 {
		t.Fatalf("restored %d, want 1", restored)
	}
	r2.e.AddRule(rule)
	for i := 0; i < 3; i++ {
		r2.e.evaluateAll()
	}
	r2.quiet(t, 0, 0)
	if a := r2.e.Active(); len(a) != 1 || a[0].State != stateUnverified {
		t.Fatalf("held again after the restart: %+v", a)
	}
}

func TestCatalogueLoadErrorIsManual(t *testing.T) {
	r := newRecoveryRig(t)
	cat, _ := alertrecovery.Load(stringsReader(`{"version":1,"rules":[{"rule":"HighCPU","mode":"presence","selector":"up","match":["device"]}]}`))
	r.e.SetRecoveryCatalogue(cat, errors.New("disk said no"))
	r.e.probeFn = func(Rule) ([]Sample, error) {
		return []Sample{{Labels: map[string]string{"device": "leaf1"}}}, nil
	}
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
	r.fire("HighCPU", "leaf1")
	r.tick()
	r.fire("HighCPU")
	for i := 0; i < 4; i++ {
		r.tick()
	}
	if a := r.only(t); a.RecoveryReason != alertrecovery.ReasonManual {
		t.Fatalf("a catalogue with a load error is not used: %+v", a)
	}
	st := r.e.RecoveryStats()
	if st.CatalogueLoaded || st.CatalogueError != "disk said no" || st.CatalogueRules != 0 {
		t.Fatalf("stats: %+v", st)
	}
}

func stringsReader(s string) *strings.Reader { return strings.NewReader(s) }

// Rotation is what stops starvation: when the rules first in order stay
// held (their subject is not reported), the rules past the budget are still
// probed on later ticks and resolve.
func TestProbeBudgetDoesNotStarveLaterRules(t *testing.T) {
	r := newRecoveryRig(t)
	var rules []string
	for i := 0; i < recoveryProbeBudget+4; i++ {
		n := fmt.Sprintf("R%02d", i)
		rules = append(rules, n)
		r.e.AddRule(Rule{Name: n, Expr: "x"})
		r.fire(n, "leaf1")
	}
	validatedRecovery(t, r.e, rules)
	late := map[string]bool{}
	for _, n := range rules[recoveryProbeBudget:] {
		late[n+" (recovery probe)"] = true
	}
	// Only the LAST rules' subject is reported; the first ones never recover.
	r.e.probeFn = func(q Rule) ([]Sample, error) {
		if late[q.Name] {
			return []Sample{{Labels: map[string]string{"device": "leaf1"}}}, nil
		}
		return nil, nil
	}
	r.tick()
	for _, n := range rules {
		r.fire(n)
	}
	for i := 0; i < 6; i++ {
		r.tick()
	}
	if n := len(r.e.Active()); n != recoveryProbeBudget {
		t.Fatalf("the %d late rules must resolve despite the held early ones: %d active", 4, n)
	}
}

func TestWriteRecoveryMetrics(t *testing.T) {
	r := newRecoveryRig(t)
	r.e.AddRule(Rule{Name: "HighCPU", Expr: "x > 90"})
	validatedRecovery(t, r.e, []string{"HighCPU"}, "leaf1")
	r.fire("HighCPU", "leaf1", "leaf2")
	r.tick()
	r.fire("HighCPU")
	r.tick()
	r.tick() // leaf1 validated and resolved; leaf2 not reported: held
	var b strings.Builder
	if err := r.e.WriteRecoveryMetrics(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		"netops_alert_recovery_catalogue_loaded 1\n",
		"netops_alert_recovery_catalogue_rules 1\n",
		"netops_alert_unverified{path=\"engine\"} 1\n",
		"netops_alert_unverified_oldest_seconds{path=\"engine\"} 60\n",
		"netops_alert_resolutions_total{path=\"engine\",reason=\"recovery_validated\"} 1\n",
		"netops_alert_resolutions_total{path=\"engine\",reason=\"no_longer_monitored\"} 0\n",
		"netops_alert_resolve_withheld_total{path=\"engine\",reason=\"not_observed\"} 1\n",
		"netops_alert_resolve_withheld_total{path=\"engine\",reason=\"confirming_recovery\"} 1\n",
		"netops_alert_resolve_withheld_total{path=\"engine\",reason=\"manual_recovery_required\"} 0\n",
		"netops_alert_recovery_probe_total{outcome=\"ok\"} 2\n",
		"netops_alert_recovery_probe_total{outcome=\"skipped\"} 0\n",
		"# TYPE netops_alert_resolutions_total counter\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in:\n%s", want, out)
		}
	}
}
