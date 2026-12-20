// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertwebhook

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/alertrecovery"
)

// The recovery gate (governance policy 1): a vmalert resolve is a claim, held
// until the catalogue's probe validates the recovery on two consecutive ticks.

// gateProbe is a scripted probe: per query, what to answer, and a count of
// calls.
type gateProbe struct {
	mu     sync.Mutex
	answer map[string][]map[string]string
	fail   map[string]bool
	calls  map[string]int
}

func newGateProbe() *gateProbe {
	return &gateProbe{answer: map[string][]map[string]string{}, fail: map[string]bool{}, calls: map[string]int{}}
}

func (p *gateProbe) set(query string, series ...map[string]string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.answer[query] = series
	p.fail[query] = false
}

func (p *gateProbe) failing(query string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.fail[query] = true
}

func (p *gateProbe) probe(_ context.Context, q string) ([]map[string]string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls[q]++
	if p.fail[q] {
		return nil, errors.New("store did not answer")
	}
	return p.answer[q], nil
}

func (p *gateProbe) called(q string) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.calls[q]
}

// consumerDeadEntry proves CorrelationConsumerDead's recovery with a series
// carrying the alert's group and severity.
const consumerDeadProbe = `corr_consumer_members > 0`

func gatePolicy(entries ...alertrecovery.Entry) RecoveryPolicy {
	byRule := map[string]alertrecovery.Entry{}
	for _, e := range entries {
		byRule[e.Rule] = e
	}
	return policyFunc(func(rule string) alertrecovery.Entry {
		if e, ok := byRule[rule]; ok {
			return e
		}
		return alertrecovery.Entry{Rule: rule, Mode: alertrecovery.ModeManual}
	})
}

func consumerDeadEntry() alertrecovery.Entry {
	return alertrecovery.Entry{Rule: "CorrelationConsumerDead", Mode: alertrecovery.ModeRecovery,
		Expr: consumerDeadProbe, Match: []string{"alertgroup", "severity"}}
}

// firingLater is vmalertFiringV2 with an endsAt far enough ahead that it is
// still a FIRING notification after the tests advance the clock by hours.
var firingLater = strings.Replace(vmalertFiringV2, `"endsAt":"2026-09-02T12:20:00Z"`, `"endsAt":"2026-09-03T12:00:00Z"`, 1)

var recoveredConsumer = map[string]string{"alertgroup": "engine-liveness", "severity": "critical", "group": "correlation"}

// newGateRig is a rig whose post() does NOT run the gate: each test ticks it.
func newGateRig(t *testing.T, rec RecoveryDeps) *rig {
	t.Helper()
	d := &fakeDispatcher{}
	c := &testClock{t: time.Date(2026, 9, 2, 12, 0, 0, 0, time.UTC)}
	m := NewMetrics()
	r := &rig{disp: d, clock: c, mx: m}
	rx, err := New(Deps{
		Dispatcher: d, Token: testToken, Cooldown: 30 * time.Minute, Now: c.now, Metrics: m,
		Recovery: rec,
		Log: func(level, msg string, fields map[string]any) {
			r.logMu.Lock()
			defer r.logMu.Unlock()
			r.logs = append(r.logs, logLine{level: level, msg: msg, fields: fields})
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	r.h, r.rx = rx.Handler(), rx
	return r
}

func (r *rig) tick(n int) {
	for i := 0; i < n; i++ {
		r.rx.r.recheck(context.Background())
		r.clock.advance(30 * time.Second)
	}
}

func fireThenResolve(t *testing.T, r *rig) {
	t.Helper()
	r.post(t, vmalertFiringV2, bearer)
	r.post(t, vmalertResolvedV2, bearer)
	if f, res := r.disp.counts(); f != 1 || res != 0 {
		t.Fatalf("after fire+resolve: fired=%d resolved=%d, want 1/0 (the resolve is held)", f, res)
	}
}

func TestNoCatalogueHoldsEveryResolveForever(t *testing.T) {
	r := newGateRig(t, RecoveryDeps{}) // zero value: no policy, no probe
	fireThenResolve(t, r)
	r.tick(50)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatalf("resolved %d times with no catalogue; a receiver that cannot validate must never resolve", res)
	}
	held, _, withheld, _ := r.mx.Recovery()
	if held != 1 || withheld[alertrecovery.ReasonManual] != 1 {
		t.Fatalf("held=%d withheld=%v, want 1 held as manual", held, withheld)
	}
	if r.rx.HeldCount() != 1 {
		t.Fatalf("HeldCount=%d", r.rx.HeldCount())
	}
}

func TestValidatedRecoveryResolvesAfterTwoTicksWithTheTriggerIdentity(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe, recoveredConsumer)
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe})
	fireThenResolve(t, r)

	r.tick(1)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("one validated tick resolved; two are required")
	}
	_, _, withheld, _ := r.mx.Recovery()
	if withheld[alertrecovery.ReasonConfirming] != 1 {
		t.Fatalf("withheld=%v, want the hold to move to confirming", withheld)
	}
	r.tick(1)
	if _, res := r.disp.counts(); res != 1 {
		t.Fatalf("resolved=%d after two validated ticks, want 1", res)
	}
	got := r.disp.resolved[0]
	if got.ID != r.disp.fired[0].ID {
		t.Fatalf("resolve id %q != trigger id %q: it would open a second incident", got.ID, r.disp.fired[0].ID)
	}
	if got.RecoveryReason != alertrecovery.ReasonRecoveryValidated {
		t.Fatalf("RecoveryReason=%q", got.RecoveryReason)
	}
	if got.ResolvedAt == nil || !got.ResolvedAt.Equal(time.Date(2026, 9, 2, 11, 58, 0, 0, time.UTC)) {
		t.Fatalf("ResolvedAt=%v, want the endsAt vmalert sent", got.ResolvedAt)
	}
	held, res, _, _ := r.mx.Recovery()
	if held != 0 || res[alertrecovery.ReasonRecoveryValidated] != 1 {
		t.Fatalf("held=%d resolutions=%v", held, res)
	}
	if got := r.mx.dispatched.Load(); got != 2 {
		t.Fatalf("dispatched_total=%d, want 2 (the trigger and the validated resolve)", got)
	}
	r.tick(5)
	if _, n := r.disp.counts(); n != 1 {
		t.Fatalf("resolved %d times; a delivered resolve is not held again", n)
	}
}

func TestSilenceIsNotRecovery(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe) // answers, with no series: the data stopped
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe})
	fireThenResolve(t, r)
	r.tick(20)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("resolved on silence")
	}
	_, _, withheld, _ := r.mx.Recovery()
	if withheld[alertrecovery.ReasonNotObserved] != 1 {
		t.Fatalf("withheld=%v, want not_observed", withheld)
	}
}

func TestASiblingDoesNotProveRecovery(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe, map[string]string{"alertgroup": "engine-liveness", "severity": "warning"})
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe})
	fireThenResolve(t, r)
	r.tick(10)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("a series of another severity proved this alert's recovery")
	}
}

func TestAGapRestartsTheConfirmation(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe, recoveredConsumer)
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe})
	fireThenResolve(t, r)
	r.tick(1)
	p.set(consumerDeadProbe) // gone again
	r.tick(1)
	p.set(consumerDeadProbe, recoveredConsumer)
	r.tick(1)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("validated, gap, validated resolved: the two ticks must be consecutive")
	}
	r.tick(1)
	if _, res := r.disp.counts(); res != 1 {
		t.Fatal("two consecutive validated ticks after the gap did not resolve")
	}
}

func TestAProbeThatFailsHolds(t *testing.T) {
	p := newGateProbe()
	p.failing(consumerDeadProbe)
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe})
	fireThenResolve(t, r)
	r.tick(10)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("resolved while the probe failed")
	}
	_, _, withheld, probes := r.mx.Recovery()
	if withheld[alertrecovery.ReasonProbeFailed] != 1 || probes["error"] != 10 {
		t.Fatalf("withheld=%v probes=%v", withheld, probes)
	}
	if !r.logged("vmalert recovery probe failed") {
		t.Fatal("a failed probe was not logged")
	}
}

func TestARefireOfAHeldAlertPagesNobody(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe) // not recovered
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe})
	fireThenResolve(t, r)
	r.tick(1)
	r.clock.advance(time.Hour) // well past the cool-down: only the gate can stop the page
	r.post(t, firingLater, bearer)
	if f, _ := r.disp.counts(); f != 1 {
		t.Fatalf("fired=%d: a held alert that fires again must not page again", f)
	}
	if r.rx.HeldCount() != 0 {
		t.Fatal("the re-fire did not clear the hold")
	}
	if r.mx.heldRefired.Load() != 1 {
		t.Fatalf("heldRefired=%d", r.mx.heldRefired.Load())
	}
	// It is open and firing again: the next resolve is a fresh hold.
	p.set(consumerDeadProbe, recoveredConsumer)
	r.tick(3)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("a resolve was delivered with no resolve notification after the re-fire")
	}
	// A firing alert that was NOT held still pages as before.
	r.clock.advance(time.Hour)
	r.post(t, firingLater, bearer)
	if f, _ := r.disp.counts(); f != 2 {
		t.Fatalf("fired=%d, want the ordinary re-page after the cool-down", f)
	}
}

func TestAResentResolveDoesNotRestartTheConfirmation(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe, recoveredConsumer)
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe})
	fireThenResolve(t, r)
	r.tick(1)
	r.post(t, vmalertResolvedV2, bearer) // vmalert resends
	r.tick(1)
	if _, res := r.disp.counts(); res != 1 {
		t.Fatal("a resent resolve restarted the confirmation streak")
	}
	_, _, withheld, _ := r.mx.Recovery()
	if withheld[alertrecovery.ReasonRecoveryNotVerified] != 1 {
		t.Fatalf("withheld=%v: the resend was counted as a new hold", withheld)
	}
}

func TestManualRulesHoldForAnOperator(t *testing.T) {
	p := newGateProbe()
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(), Probe: p.probe}) // the rule has no entry
	fireThenResolve(t, r)
	r.tick(5)
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("a manual rule resolved on its own")
	}
	if len(p.calls) != 0 {
		t.Fatalf("a manual rule was probed: %v", p.calls)
	}
	if _, _, _, probes := r.mx.Recovery(); probes["skipped"] != 0 {
		t.Fatalf("probes=%v: a manual rule has no probe to skip", probes)
	}
}

// The probe series are matched against the labels vmalert SENT, not the
// receiver's normalized copy: layer="correlation" is rewritten to
// layer="platform" for routing, and a catalogue entry joining on layer must
// still see the rule's own value.
func TestRecoveryMatchesTheLabelsVmalertSent(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe, map[string]string{"layer": "correlation", "alertgroup": "engine-liveness"})
	e := consumerDeadEntry()
	e.Match = []string{"layer", "alertgroup"}
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(e), Probe: p.probe})
	fireThenResolve(t, r)
	if got := r.disp.fired[0].Labels["layer"]; got != "platform" {
		t.Fatalf("delivered layer=%q: the routing normalization this test relies on changed", got)
	}
	r.tick(2)
	if _, res := r.disp.counts(); res != 1 {
		t.Fatal("a recovery matching the labels vmalert sent did not resolve")
	}
}

func TestTheProbeBudgetRotatesAcrossRules(t *testing.T) {
	p := newGateProbe()
	var entries []alertrecovery.Entry
	n := recheckProbeBudget + 8
	for i := 0; i < n; i++ {
		rule := fmt.Sprintf("Rule%03d", i)
		q := "probe_" + rule
		entries = append(entries, alertrecovery.Entry{Rule: rule, Mode: alertrecovery.ModeRecovery, Expr: q, Match: []string{"alertname"}})
		p.set(q, map[string]string{"alertname": rule})
	}
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(entries...), Probe: p.probe})
	for i := 0; i < n; i++ {
		rule := fmt.Sprintf("Rule%03d", i)
		r.post(t, fmt.Sprintf(`[{"startsAt":"2026-09-02T11:45:00Z","endsAt":"2026-09-02T11:58:00Z","labels":{"alertname":%q,"severity":"warning","layer":"stack"}}]`, rule), bearer)
	}
	r.tick(1)
	probed := 0
	for i := 0; i < n; i++ {
		if p.called("probe_"+fmt.Sprintf("Rule%03d", i)) > 0 {
			probed++
		}
	}
	if probed != recheckProbeBudget {
		t.Fatalf("first tick probed %d rules, want the budget %d", probed, recheckProbeBudget)
	}
	_, _, _, probes := r.mx.Recovery()
	if probes["skipped"] != 8 {
		t.Fatalf("probes=%v, want 8 skipped", probes)
	}
	r.tick(1)
	for i := 0; i < n; i++ {
		if p.called("probe_"+fmt.Sprintf("Rule%03d", i)) == 0 {
			t.Fatalf("Rule%03d starved after two ticks", i)
		}
	}
	r.tick(6)
	if _, res := r.disp.counts(); res != n {
		t.Fatalf("resolved %d of %d: a rotating budget must reach every rule", res, n)
	}
}

func TestTheHeldSetIsBoundedAndEvictionNeverResolves(t *testing.T) {
	r := newGateRig(t, RecoveryDeps{})
	for i := 0; i <= maxHeld; i++ {
		r.post(t, fmt.Sprintf(`[{"startsAt":"2026-09-02T11:45:00Z","endsAt":"2026-09-02T11:58:00Z","labels":{"alertname":"Held%05d","severity":"warning","layer":"stack"}}]`, i), bearer)
		r.clock.advance(time.Millisecond)
	}
	if got := r.rx.HeldCount(); got != maxHeld {
		t.Fatalf("held=%d, want the bound %d", got, maxHeld)
	}
	if r.mx.heldEvicted.Load() != 1 {
		t.Fatalf("evicted=%d", r.mx.heldEvicted.Load())
	}
	r.rx.r.gate.mu.Lock()
	for _, h := range r.rx.r.gate.held {
		if h.alert.Rule == "Held00000" {
			t.Error("the oldest hold survived; the newest must be kept")
		}
	}
	r.rx.r.gate.mu.Unlock()
	if _, res := r.disp.counts(); res != 0 {
		t.Fatal("an eviction resolved a page")
	}
	if !r.logged("vmalert held resolve evicted") {
		t.Fatal("eviction was silent")
	}
}

func TestTenantAndCustomerRefusalsComeBeforeTheHold(t *testing.T) {
	r := newGateRig(t, RecoveryDeps{})
	r.post(t, `[{"startsAt":"2026-09-02T11:45:00Z","endsAt":"2026-09-02T11:58:00Z","labels":{"alertname":"X","tenant_id":"acme"}}]`, bearer)
	r.post(t, `[{"startsAt":"2026-09-02T11:45:00Z","endsAt":"2026-09-02T11:58:00Z","labels":{"alertname":"DeviceUnreachable","device":"spine1"}}]`, bearer)
	if r.rx.HeldCount() != 0 {
		t.Fatal("a refused alert was held: it must be dropped before the gate")
	}
}

func TestHeldResolvesReachThePhoneOnlyWhenValidated(t *testing.T) {
	hr := newHostRig(t, 30*time.Minute, newFakePusher())
	hr.validate = false
	p := newGateProbe()
	hr.rx.r.deps.Recovery = RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe}
	hr.post(t, vmalertFiringV2, bearer)
	hr.post(t, vmalertResolvedV2, bearer)
	hr.rig.tick(4)
	if _, _, resolved := hr.mx.HostPushed(); resolved != 0 {
		t.Fatalf("the phone got %d all-clears for an unvalidated recovery", resolved)
	}
	p.set(consumerDeadProbe, recoveredConsumer)
	hr.rig.tick(2)
	waitFor(t, func() bool { _, _, resolved := hr.mx.HostPushed(); return resolved == 1 })
}

func TestRunRecoveryTicksAndStops(t *testing.T) {
	p := newGateProbe()
	p.set(consumerDeadProbe, recoveredConsumer)
	r := newGateRig(t, RecoveryDeps{Policy: gatePolicy(consumerDeadEntry()), Probe: p.probe, Interval: time.Millisecond})
	fireThenResolve(t, r)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { r.rx.RunRecovery(ctx); close(done) }()
	waitFor(t, func() bool { _, res := r.disp.counts(); return res == 1 })
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("RunRecovery did not stop on cancel")
	}
}

func TestRecoveryMetricsAreWrittenOncePerFamily(t *testing.T) {
	r := newGateRig(t, RecoveryDeps{})
	fireThenResolve(t, r)
	var b bytes.Buffer
	r.mx.Write(&b)
	out := b.String()
	for _, want := range []string{
		"netops_alert_webhook_resolves_held 1",
		`netops_alert_webhook_resolutions_total{reason="recovery_validated"} 0`,
		`netops_alert_webhook_resolve_withheld_total{reason="recovery_not_verified"} 1`,
		`netops_alert_webhook_recovery_probe_total{outcome="error"} 0`,
		"netops_alert_webhook_held_evicted_total 0",
		"netops_alert_webhook_held_refired_total 0",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q", want)
		}
	}
	seen := map[string]bool{}
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(line, "# TYPE ") {
			name := strings.Fields(line)[2]
			if seen[name] {
				t.Errorf("family %s declared twice", name)
			}
			seen[name] = true
		}
	}
}

// logged reports whether the receiver logged a line starting with msg.
func (r *rig) logged(msg string) bool {
	for _, l := range r.lines() {
		if strings.HasPrefix(l.msg, msg) {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if ok() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("condition not met within 5s")
}
