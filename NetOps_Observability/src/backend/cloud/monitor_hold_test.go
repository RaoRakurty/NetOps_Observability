// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package cloud

// Governance policy 1 (2026-12-20): an open cloud-monitor alert resolves only
// on a MEASURED recovery. No data, a store that does not answer, or the
// resource leaving the inventory holds it open, silently.

import (
	"context"
	"strings"
	"testing"
	"time"
)

func holdDef() Monitor {
	return Monitor{ID: "m1", Name: "High CPU", Metric: "cloud_cpu_util",
		Mode: MonitorModeThreshold, Condition: MonitorCondAbove, Threshold: 90,
		Enabled: true, LastState: MonitorStateNever}
}

// reading: "fire" (95), "ok" (50), "none" (no samples), "down" (no answer).
func readingQuery(r *string) func(context.Context, string) map[string]float64 {
	return func(context.Context, string) map[string]float64 {
		switch *r {
		case "fire":
			return map[string]float64{"i-1": 95}
		case "ok":
			return map[string]float64{"i-1": 50}
		case "none":
			return map[string]float64{}
		}
		return nil
	}
}

func TestOpenMonitorAlertHoldsOnSilenceAndResolvesOnMeasuredRecovery(t *testing.T) {
	r := "fire"
	e, store, events := evalHarness(t, holdDef(), []string{"i-1"}, readingQuery(&r))
	ctx := context.Background()
	clock := time.Unix(1_700_000_000, 0).UTC()
	e.deps.Now = func() time.Time { clock = clock.Add(time.Minute); return clock }

	e.evaluateAll(ctx)
	if st := monState(t, store, "m1"); !st.AlertOpen || st.UnobservedSince != "" {
		t.Fatalf("firing: %+v", st)
	}
	r = "none"
	e.evaluateAll(ctx)
	first := monState(t, store, "m1").UnobservedSince
	for _, silent := range []string{"down", "none"} {
		r = silent
		e.evaluateAll(ctx)
	}
	st := monState(t, store, "m1")
	if st.UnobservedSince != first {
		t.Fatalf("a hold keeps the time it began: %q, first %q", st.UnobservedSince, first)
	}
	if len(*events) != 1 {
		t.Fatalf("silence must send nothing (no resolve, no re-fire): %v", *events)
	}
	if !st.AlertOpen || st.UnobservedSince == "" || !strings.Contains(st.LastReason, "recovery not verified") {
		t.Fatalf("held alert must stay open and say why: %+v", st)
	}
	if st.LastState != MonitorStateNoData {
		t.Fatalf("the monitor still reports what it saw: %q", st.LastState)
	}
	since := st.UnobservedSince

	r = "fire" // it is still firing when the data returns: no second page
	e.evaluateAll(ctx)
	if st := monState(t, store, "m1"); len(*events) != 1 || !st.AlertOpen || st.UnobservedSince != "" {
		t.Fatalf("re-fire after silence: events %v, %+v", *events, st)
	}
	r = "none"
	e.evaluateAll(ctx)
	if st := monState(t, store, "m1"); st.UnobservedSince == "" || st.UnobservedSince == since {
		t.Fatalf("a new hold records when IT began, not the old one: %q (old %q)", st.UnobservedSince, since)
	}
	r = "ok"
	e.evaluateAll(ctx)
	st = monState(t, store, "m1")
	if len(*events) != 2 || (*events)[1] != "resolve:High CPU" {
		t.Fatalf("a measured recovery resolves exactly once: %v", *events)
	}
	if st.AlertOpen || st.UnobservedSince != "" || strings.Contains(st.LastReason, "not verified") {
		t.Fatalf("after recovery: %+v", st)
	}
	e.evaluateAll(ctx)
	if len(*events) != 2 {
		t.Fatalf("no repeat resolve: %v", *events)
	}
}

// The scoped resource leaves the inventory while firing: held, not resolved.
func TestOpenMonitorAlertHoldsWhenTheResourceLeaves(t *testing.T) {
	def := holdDef()
	def.ResourceID = "i-1"
	r := "fire"
	ids := []string{"i-1"}
	store := NewMonitorStore("")
	if ok, err := store.Upsert("t1", def); err != nil || !ok {
		t.Fatal("seed")
	}
	e, _, events := evalHarness(t, def, ids, readingQuery(&r))
	e.store = store
	e.deps.ResourceIDs = func(context.Context, string) ([]string, error) { return ids, nil }
	e.evaluateAll(context.Background())
	ids = nil
	e.evaluateAll(context.Background())
	if st := monState(t, store, "m1"); len(*events) != 1 || !st.AlertOpen {
		t.Fatalf("resource gone: events %v, %+v", *events, st)
	}
}

// A record written before AlertOpen existed: firing means a page is open.
func TestLegacyFiringRecordIsTreatedAsOpen(t *testing.T) {
	def := holdDef()
	def.LastState = MonitorStateFiring
	r := "none"
	e, store, events := evalHarness(t, def, []string{"i-1"}, readingQuery(&r))
	e.evaluateAll(context.Background())
	if st := monState(t, store, "m1"); len(*events) != 0 || !st.AlertOpen {
		t.Fatalf("legacy firing → no data: events %v, %+v", *events, st)
	}
	r = "ok"
	e.evaluateAll(context.Background())
	if len(*events) != 1 || (*events)[0] != "resolve:High CPU" {
		t.Fatalf("legacy record resolves on a measured recovery: %v", *events)
	}
}

// Nothing open, nothing to send: silence and ok on a monitor that never fired.
func TestNeverFiredMonitorSendsNothing(t *testing.T) {
	r := "none"
	e, store, events := evalHarness(t, holdDef(), []string{"i-1"}, readingQuery(&r))
	for _, x := range []string{"none", "down", "ok", "none"} {
		r = x
		e.evaluateAll(context.Background())
	}
	if st := monState(t, store, "m1"); len(*events) != 0 || st.AlertOpen || st.UnobservedSince != "" {
		t.Fatalf("events %v, %+v", *events, st)
	}
}
