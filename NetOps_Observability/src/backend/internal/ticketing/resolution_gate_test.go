// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// resolution_gate_test.go — governance policy 1 (2026-12-20): a page resolves
// on its own only after recovery was validated. Positive, negative,
// contradictory and missing-evidence cases, the sweep wiring, and its bounds.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var (
	gateRecovered = closeT0.Add(-40 * time.Minute)
	gateUntil     = gateRecovered.Add(30 * time.Minute)
)

func validatedVerdict() RecoveryVerdict {
	return RecoveryVerdict{Read: true, Recovered: true, RecoveredAt: gateRecovered,
		Monitoring: MonitoringCompletedNoRecurrence, MonitoringUntil: gateUntil}
}

func liveLink(system string) Link {
	return Link{TenantID: "t_a", CorrObjectID: corrA, ExternalSystem: system, SysID: "sys-1", Status: "open"}
}

func TestDecideResolve(t *testing.T) {
	with := func(f func(*RecoveryVerdict)) RecoveryVerdict { v := validatedVerdict(); f(&v); return v }
	cases := []struct {
		name   string
		l      Link
		v      RecoveryVerdict
		reason string
	}{
		// positive
		{"recovered + monitoring completed", liveLink("pagerduty"), validatedVerdict(), ResolveReasonValidated},
		{"service not verified still resolves (said in the note)", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.ServiceVerified = false }), ResolveReasonValidated},
		{"an updated link is live", func() Link { l := liveLink("pagerduty"); l.Status = "updated"; return l }(), validatedVerdict(), ResolveReasonValidated},
		// negative
		{"no longer observed: closed by silence", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Recovered, v.RecoveredAt = false, time.Time{} }), ResolveReasonNotRecovered},
		{"recurred inside the window", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Monitoring = "recurred" }), ResolveReasonRecurred},
		{"monitoring still running", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Monitoring = "active" }), ResolveReasonMonitoringActive},
		{"ServiceNow is closed by a person", liveLink("servicenow"), validatedVerdict(), ResolveReasonNotResolveCapable},
		{"Jira is closed by a person", liveLink("jira"), validatedVerdict(), ResolveReasonNotResolveCapable},
		{"already resolved", func() Link { l := liveLink("pagerduty"); l.Status = "resolved"; return l }(), validatedVerdict(), CloseReasonNotLive},
		{"never filed (no external id)", func() Link { l := liveLink("pagerduty"); l.SysID = ""; return l }(), validatedVerdict(), CloseReasonNotLive},
		// contradictory
		{"recovered without a recovery time", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.RecoveredAt = time.Time{} }), ResolveReasonNotRecovered},
		{"monitoring 'completed' before the recovery", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.MonitoringUntil = gateRecovered.Add(-time.Minute) }), ResolveReasonMonitoringFailed},
		{"monitoring 'completed' the instant it recovered", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.MonitoringUntil = gateRecovered }), ResolveReasonMonitoringFailed},
		{"monitoring 'completed' with no end", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.MonitoringUntil = time.Time{} }), ResolveReasonMonitoringFailed},
		{"completed but not recovered", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Recovered = false }), ResolveReasonNotRecovered},
		// missing evidence
		{"the report could not be read", liveLink("pagerduty"), RecoveryVerdict{}, ResolveReasonUnread},
		{"read flag off even with good facts", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Read = false }), ResolveReasonUnread},
		{"monitoring not verified (telemetry gap)", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Monitoring = "not_verified" }), ResolveReasonMonitoringFailed},
		{"monitoring never started", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Monitoring = "not_started" }), ResolveReasonMonitoringActive},
		{"monitoring state missing", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Monitoring = "" }), ResolveReasonMonitoringActive},
		{"an unknown monitoring state", liveLink("pagerduty"),
			with(func(v *RecoveryVerdict) { v.Monitoring = "completed" }), ResolveReasonMonitoringFailed},
	}
	for _, c := range cases {
		d := DecideResolve(c.l, c.v)
		if d.Reason != c.reason {
			t.Errorf("%s: reason = %q, want %q", c.name, d.Reason, c.reason)
		}
		if (d.Action == ActionResolve) != (c.reason == ResolveReasonValidated) {
			t.Errorf("%s: action = %q with reason %q", c.name, d.Action, d.Reason)
		}
	}
}

func TestResolutionTextSaysWhatWasAndWasNotValidated(t *testing.T) {
	v := validatedVerdict()
	got := v.ResolutionText("https://correlix.example/x")
	for _, w := range []string{"Recovered: recovery was observed at 2026-12-01 09:20 UTC", "monitoring through 2026-12-01 09:50 UTC found no recurrence",
		"Service restoration was not verified", "Correlix evidence: https://correlix.example/x"} {
		if !strings.Contains(got, w) {
			t.Errorf("text lacks %q:\n%s", w, got)
		}
	}
	v.ServiceVerified = true
	if got := v.ResolutionText(""); strings.Contains(got, "not verified") || strings.Contains(got, "evidence:") {
		t.Errorf("verified service with no link: %q", got)
	}
}

// gateRig is the close rig with a scripted recovery reader.
type gateRig struct {
	*closeRig
	verdict RecoveryVerdict
	err     error
	reads   int
	asked   []string
}

func newGateRig(t *testing.T) *gateRig {
	g := &gateRig{closeRig: newCloseRig(t)}
	g.sweeper = NewCloseSweeper(CloseSweeperConfig{
		Store: g.store, Read: g.states.read, Settle: DefaultCloseSettle, Counters: g.counters,
		EvidenceURL: func(id string) string { return "https://correlix.example/app/correlations/" + id },
		Recovery: func(_ context.Context, tenant, id string, _ time.Time) (RecoveryVerdict, error) {
			g.reads++
			g.asked = append(g.asked, tenant+"/"+id)
			return g.verdict, g.err
		},
	})
	return g
}

func TestSweepResolvesAPageOnlyOnValidatedRecovery(t *testing.T) {
	g := newGateRig(t)
	g.link("t_a", corrA, "pagerduty", "open")
	g.link("t_a", corrA, "servicenow", "open")
	g.states.set(corrA, closedAt("t_a", closeT0))

	// Held while monitoring runs: nothing queued for the page.
	g.verdict = validatedVerdict()
	g.verdict.Monitoring = "active"
	now := closeT0.Add(DefaultCloseSettle)
	g.sweep(now)
	for _, it := range g.outbox("t_a") {
		if it.ExternalSystem == "pagerduty" {
			t.Fatalf("held page queued %+v", it)
		}
	}
	if g.counters.RecoveryNotVerified.Load() != 1 {
		t.Fatalf("held count = %d", g.counters.RecoveryNotVerified.Load())
	}

	// Inside the recheck interval the page is not re-read.
	g.verdict = validatedVerdict()
	g.sweep(now.Add(gateRecheck - time.Second))
	if g.reads != 1 {
		t.Fatalf("reads = %d inside the recheck interval, want 1", g.reads)
	}

	// Validated: one resolve with the basis the worker requires.
	if n := g.sweep(now.Add(gateRecheck)); n != 1 {
		t.Fatalf("validated sweep enqueued %d", n)
	}
	var pd []OutboxItem
	for _, it := range g.outbox("t_a") {
		if it.ExternalSystem == "pagerduty" {
			pd = append(pd, it)
		}
	}
	if len(pd) != 1 || pd[0].Action != ActionResolve || pd[0].Payload[ResolutionBasisKey] != ResolutionBasisRecoveryValidated {
		t.Fatalf("page outbox = %+v", pd)
	}
	if pd[0].TenantID != "t_a" || !strings.HasPrefix(pd[0].Payload["note"].(string), "Recovered:") {
		t.Fatalf("resolve row = %+v", pd[0])
	}
	if g.counters.ResolveValidated.Load() != 1 {
		t.Fatalf("validated count = %d", g.counters.ResolveValidated.Load())
	}
	g.drain(now)
	if g.adapters["pagerduty"].resolves != 1 || g.linkStatus("t_a", corrA, "pagerduty") != "resolved" {
		t.Fatalf("page not resolved: resolves=%d link=%q", g.adapters["pagerduty"].resolves, g.linkStatus("t_a", corrA, "pagerduty"))
	}
	// ServiceNow got its note and was never resolved; the reader was asked
	// only about the page, in its own tenant.
	if g.adapters["servicenow"].resolves != 0 {
		t.Fatal("ServiceNow was resolved")
	}
	for _, a := range g.asked {
		if a != "t_a/"+corrA {
			t.Fatalf("reader asked %q", a)
		}
	}
	// A resolved page is never read or resolved again.
	reads := g.reads
	g.sweep(now.Add(2 * gateRecheck))
	if g.reads != reads {
		t.Fatal("a resolved page was read again")
	}
}

func TestSweepHoldsWhenTheRecoveryReadFails(t *testing.T) {
	g := newGateRig(t)
	g.link("t_a", corrA, "pagerduty", "open")
	g.states.set(corrA, closedAt("t_a", closeT0))
	g.verdict, g.err = validatedVerdict(), errors.New("clickhouse down")
	if n := g.sweep(closeT0.Add(DefaultCloseSettle)); n != 0 {
		t.Fatalf("enqueued %d on a failed read", n)
	}
	if g.counters.Failures.Load() != 1 || g.counters.RecoveryNotVerified.Load() != 1 {
		t.Fatalf("failures=%d held=%d", g.counters.Failures.Load(), g.counters.RecoveryNotVerified.Load())
	}
}

// A silence resolve refused before the gate existed holds the close key; the
// validated resolve has its own and still goes through.
func TestValidatedResolveIsNotBlockedByARefusedSilenceResolve(t *testing.T) {
	g := newGateRig(t)
	g.link("t_a", corrA, "pagerduty", "open")
	l, _, err := g.store.GetLink(context.Background(), "t_a", false, corrA, "pagerduty")
	if err != nil {
		t.Fatal(err)
	}
	old := pageResolveItem(nil)
	old.IdempotencyKey = closeIdempotencyKey(l, ActionResolve)
	if _, err := g.store.EnqueueOutbox(context.Background(), old); err != nil {
		t.Fatal(err)
	}
	g.drain(closeT0) // refused and audited
	g.states.set(corrA, closedAt("t_a", closeT0))
	g.verdict = validatedVerdict()
	if n := g.sweep(closeT0.Add(DefaultCloseSettle)); n != 1 {
		t.Fatalf("validated resolve enqueued %d", n)
	}
	g.drain(closeT0)
	if g.adapters["pagerduty"].resolves != 1 {
		t.Fatalf("resolves = %d", g.adapters["pagerduty"].resolves)
	}
}

// Without a reader (a build that never wires one) pages never resolve.
func TestNoReaderNeverResolves(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "pagerduty", "open")
	r.states.set(corrA, closedAt("t_a", closeT0))
	if n := r.sweep(closeT0.Add(time.Hour)); n != 0 {
		t.Fatalf("enqueued %d", n)
	}
	if r.counters.RecoveryNotVerified.Load() != 1 {
		t.Fatalf("held = %d", r.counters.RecoveryNotVerified.Load())
	}
}

// Bounds: one tick reads at most gateReadsPerTick verdicts; the recheck map
// is reset at its cap.
func TestGateReadsAreBounded(t *testing.T) {
	g := newGateRig(t)
	for i := 0; i < gateReadsPerTick+10; i++ {
		id := strings.Replace(corrA, "0001", "1"+string(rune('a'+i%26))+string(rune('a'+i/26))+"0", 1)
		g.link("t_a", id, "pagerduty", "open")
		g.states.set(id, closedAt("t_a", closeT0))
	}
	g.verdict = validatedVerdict()
	g.verdict.Monitoring = "active"
	g.sweep(closeT0.Add(DefaultCloseSettle))
	if g.reads != gateReadsPerTick {
		t.Fatalf("reads in one tick = %d, want %d", g.reads, gateReadsPerTick)
	}
	for i := 0; i < gateMapCap; i++ {
		g.sweeper.gateNext[string(rune(i))+"x"] = closeT0
	}
	g.sweeper.gate(context.Background(), liveLink("pagerduty"), closeT0)
	if len(g.sweeper.gateNext) != 1 {
		t.Fatalf("recheck map = %d entries after the cap reset", len(g.sweeper.gateNext))
	}
}

// EnqueueValidatedResolve refuses what the gate refuses: no caller can queue a
// resolve for an unvalidated verdict.
func TestEnqueueValidatedResolveRefusesUnvalidated(t *testing.T) {
	store := NewMemStore()
	v := validatedVerdict()
	v.Monitoring = "recurred"
	if ok, err := EnqueueValidatedResolve(context.Background(), store, liveLink("pagerduty"), v, ""); ok || err == nil {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	ok, err := EnqueueValidatedResolve(context.Background(), store, liveLink("pagerduty"), validatedVerdict(), "")
	if !ok || err != nil {
		t.Fatalf("validated: ok=%v err=%v", ok, err)
	}
	if ok, _ := EnqueueValidatedResolve(context.Background(), store, liveLink("pagerduty"), validatedVerdict(), ""); ok {
		t.Fatal("a second validated resolve for the same page was queued")
	}
}
