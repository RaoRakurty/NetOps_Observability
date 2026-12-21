// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"strings"
	"testing"
	"time"
)

func tBase() time.Time { return time.Date(2026, 6, 24, 12, 0, 0, 0, time.UTC) }

func TestDeriveLifecycle_GroundedWithOwner(t *testing.T) {
	b := tBase()
	c := CorrTimeFacts{
		WindowStart: b, FirstIngest: b.Add(2 * time.Second),
		CreatedAt: b.Add(30 * time.Second), VerdictTier: "confirmed",
		Owner: "isp", EvidenceMissing: false, Confidence: 0.9,
	}
	lc := DeriveLifecycle(c, ITSMTimeFacts{})

	if lc[EvFirstSignal].At != b {
		t.Fatalf("first_signal should be window_start")
	}
	if lc[EvDetected].At != b.Add(2*time.Second) {
		t.Fatalf("detected should be first ingest (detection latency)")
	}
	if lc[EvCorrelationCompleted].At != b.Add(30*time.Second) {
		t.Fatalf("correlation_completed should be created_at")
	}
	if _, ok := lc[EvRootDomainIdentified]; !ok {
		t.Fatalf("grounded verdict must produce root_domain_identified")
	}
	oi, ok := lc[EvOwnerIdentified]
	if !ok || oi.Source != SrcInferred {
		t.Fatalf("owner_identified must exist and be inferred timing: %+v", oi)
	}
	if _, ok := lc[EvEvidenceReady]; !ok {
		t.Fatalf("evidence satisfied must produce evidence_ready")
	}
	// confidence floored/propagated from top_confidence on grounded stamps
	if lc[EvRootDomainIdentified].Confidence != 0.9 {
		t.Fatalf("root_domain confidence should carry top_confidence 0.9")
	}
}

func TestDeriveLifecycle_UndeterminedNoIsolation(t *testing.T) {
	b := tBase()
	c := CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(20 * time.Second),
		VerdictTier: "undetermined", Owner: "", EvidenceMissing: true, Confidence: 0.2,
	}
	lc := DeriveLifecycle(c, ITSMTimeFacts{})

	if _, ok := lc[EvRootDomainIdentified]; ok {
		t.Fatalf("undetermined must NOT produce root_domain_identified (TTI incomplete)")
	}
	if _, ok := lc[EvOwnerIdentified]; ok {
		t.Fatalf("no owner → no owner_identified")
	}
	if _, ok := lc[EvEvidenceReady]; ok {
		t.Fatalf("evidence_missing → no evidence_ready (drives evidence_missing driver)")
	}
	// correlation still completed, so TTC computes; TTI/TTE stay incomplete (honest).
	ms := ComputeTimeMetrics(lc, "v1", b)
	var tti TimeMetric
	for _, m := range ms {
		if m.Name == MetricTTI {
			tti = m
		}
	}
	if tti.Complete {
		t.Fatalf("TTI must be incomplete for an undetermined object")
	}
}

func TestDeriveLifecycle_ITSMOwnedSource(t *testing.T) {
	b := tBase()
	itsm := ITSMTimeFacts{
		TicketCreated: b.Add(40 * time.Second),
		Acknowledged:  b.Add(70 * time.Second),
		Recovered:     b.Add(120 * time.Second),
		Closed:        b.Add(300 * time.Second),
	}
	lc := DeriveLifecycle(CorrTimeFacts{WindowStart: b, CreatedAt: b.Add(20 * time.Second)}, itsm)

	for _, ev := range []EventType{EvTicketCreated, EvAcknowledged, EvRecovered, EvClosed} {
		if lc[ev].Source != SrcITSM {
			t.Fatalf("%s must be source=itsm, got %s", ev, lc[ev].Source)
		}
	}
	// TTA = acknowledged − ticket_created = 30s (not impact→ack)
	ms := ComputeTimeMetrics(lc, "v1", b)
	for _, m := range ms {
		if m.Name == MetricTTA && (!m.Complete || m.DurationMs != 30_000) {
			t.Fatalf("TTA should be 30s ticket→ack: %+v", m)
		}
	}
}

func TestDeriveLifecycle_DetectionNeverBeforeOnset(t *testing.T) {
	b := tBase()
	// ingest reported BEFORE onset (skew) → detection clamps to onset, not negative.
	lc := DeriveLifecycle(CorrTimeFacts{WindowStart: b, FirstIngest: b.Add(-5 * time.Second)}, ITSMTimeFacts{})
	if lc[EvDetected].At != b {
		t.Fatalf("detection must not precede first_signal; got %v", lc[EvDetected].At)
	}
}

// ── telemetry outage boundaries (v3 mapping, governance policy 5) ───────────
//
// Correlix stamps an outage boundary only from the case's reconciled recovery.
// A closed window is the last observation, never a restoration.

func reconciled(first time.Time, rec time.Time, verified bool, comp time.Time) *RecoveryFacts {
	return &RecoveryFacts{
		FirstObserved: first, RecoveredAt: rec, ServiceVerified: verified,
		ComponentRecoveredAt: comp, ComponentConfirmed: !comp.IsZero(),
	}
}

func metricOf(lc Lifecycle, name MetricName) TimeMetric {
	for _, m := range ComputeTimeMetrics(lc, "v", tBase()) {
		if m.Name == name {
			return m
		}
	}
	return TimeMetric{}
}

func TestDeriveLifecycle_ClosedObjectIsLastObservedNeverRecovered(t *testing.T) {
	b := tBase()
	end := b.Add(9 * time.Minute)
	lc := DeriveLifecycle(CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(30 * time.Second),
		VerdictTier: "confirmed", Owner: "isp", Confidence: 0.9,
		State: "closed", WindowEnd: end,
	}, ITSMTimeFacts{})
	for _, ev := range []EventType{EvRecovered, EvServiceRestored, EvComponentRecovered} {
		if _, ok := lc[ev]; ok {
			t.Fatalf("a closed window stamped %s: a closure is never a restoration", ev)
		}
	}
	lo, ok := lc[EvLastObserved]
	if !ok || !lo.At.Equal(end) || lo.Source != SrcInferred || lo.Kind != KindQuietWindowEnd {
		t.Fatalf("last_observed = %+v, want window_end, inferred, quiet_window_end", lo)
	}
	if lo.Confidence != inferredRecoveryMaxConfidence {
		t.Fatalf("last_observed confidence %v, want the %v cap", lo.Confidence, inferredRecoveryMaxConfidence)
	}
	if got := ClassOf(EvLastObserved, lo.Source, MeasurementRef{Kind: lo.Kind}); got != ProvInferred {
		t.Fatalf("last_observed class %s, want inferred", got)
	}
	for _, name := range []MetricName{MetricTTRRecovery, MetricTTRService, MetricTTRComponent} {
		if m := metricOf(lc, name); m.Complete {
			t.Fatalf("%s completed on a closed window: %+v", name, m)
		}
	}
	// The bottleneck copy still says what happened, without claiming recovery.
	d, msg := DeriveCurrentBottleneck(lc, DriverContext{Owner: "isp"})
	if d != DriverClosure || !strings.HasPrefix(msg, "No longer observed") {
		t.Fatalf("driver %s %q", d, msg)
	}
}

func TestDeriveLifecycle_ServiceRestoredEndsTheTelemetryMTTR(t *testing.T) {
	b := tBase()
	first, rec := b.Add(-time.Minute), b.Add(14*time.Minute)
	lc := DeriveLifecycle(CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(30 * time.Second), Confidence: 0.9,
		State: "closed", WindowEnd: b.Add(9 * time.Minute),
		Recovery: reconciled(first, rec, true, b.Add(12*time.Minute)),
	}, ITSMTimeFacts{})
	if _, ok := lc[EvLastObserved]; ok {
		t.Fatal("a restored case also stamped last_observed")
	}
	svc := metricOf(lc, MetricTTRService)
	if !svc.Complete || svc.DurationMs != (15*time.Minute).Milliseconds() ||
		svc.StartClass != ProvTelemetryVerified || svc.EndClass != ProvTelemetryVerified || svc.IsInferred {
		t.Fatalf("ttr_service = %+v, want 15m, telemetry_verified at both ends", svc)
	}
	comp := metricOf(lc, MetricTTRComponent)
	if !comp.Complete || comp.DurationMs != (13*time.Minute).Milliseconds() || comp.EndClass != ProvTelemetryVerified {
		t.Fatalf("ttr_component = %+v, want 13m", comp)
	}
	if m := metricOf(lc, MetricTTRRecovery); m.Complete {
		t.Fatalf("the operator family completed from telemetry: %+v", m)
	}
	d, msg := DeriveCurrentBottleneck(lc, DriverContext{EvidenceMissing: false, Owner: "isp"})
	if d == DriverWorkflow || strings.Contains(msg, "No longer observed") {
		t.Fatalf("driver %s %q for a restored service", d, msg)
	}
}

func TestDeriveLifecycle_ComponentRecoveryIsNotServiceRestoration(t *testing.T) {
	b := tBase()
	lc := DeriveLifecycle(CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(30 * time.Second),
		State: "closed", WindowEnd: b.Add(9 * time.Minute),
		Recovery: reconciled(b, b.Add(8*time.Minute), false, b.Add(8*time.Minute)),
	}, ITSMTimeFacts{})
	if _, ok := lc[EvServiceRestored]; ok {
		t.Fatal("an unverified recovery stamped service_restored")
	}
	if m := metricOf(lc, MetricTTRComponent); !m.Complete {
		t.Fatalf("ttr_component = %+v", m)
	}
	if m := metricOf(lc, MetricTTRService); m.Complete || m.MissingEvent != string(EvServiceRestored) {
		t.Fatalf("ttr_service = %+v, want incomplete on service_restored", m)
	}
	if _, ok := lc[EvLastObserved]; !ok {
		t.Fatal("a closed case without a service restoration must state its last observation")
	}
}

func TestDeriveLifecycle_MissingAndContradictoryRecovery(t *testing.T) {
	b := tBase()
	cases := map[string]*RecoveryFacts{
		"no onset":                 reconciled(time.Time{}, b.Add(5*time.Minute), true, b.Add(5*time.Minute)),
		"recovery before onset":    reconciled(b, b.Add(-time.Minute), true, b.Add(-time.Minute)),
		"verified but no time":     reconciled(b, time.Time{}, true, time.Time{}),
		"component not confirmed":  {FirstObserved: b, ComponentRecoveredAt: b.Add(time.Minute)},
		"not reconciled (nil)":     nil,
		"empty reconciled":         {},
		"onset only, still active": reconciled(b, time.Time{}, false, time.Time{}),
	}
	for name, r := range cases {
		lc := DeriveLifecycle(CorrTimeFacts{
			WindowStart: b, CreatedAt: b.Add(30 * time.Second), State: "open", Recovery: r,
		}, ITSMTimeFacts{})
		for _, ev := range []EventType{EvServiceRestored, EvComponentRecovered, EvRecovered, EvLastObserved} {
			if _, ok := lc[ev]; ok {
				t.Errorf("%s: stamped %s", name, ev)
			}
		}
	}
}

func TestDeriveLifecycle_MergedNeverCarriesABoundary(t *testing.T) {
	b := tBase()
	for _, state := range []string{"merged", "superseded", "MERGED"} {
		lc := DeriveLifecycle(CorrTimeFacts{
			WindowStart: b, CreatedAt: b.Add(30 * time.Second), Confidence: 0.9,
			State: state, WindowEnd: b.Add(9 * time.Minute),
			Recovery: reconciled(b, b.Add(5*time.Minute), true, b.Add(5*time.Minute)),
		}, ITSMTimeFacts{})
		for _, ev := range []EventType{EvFirstObserved, EvServiceRestored, EvComponentRecovered, EvLastObserved, EvRecovered} {
			if _, ok := lc[ev]; ok {
				t.Fatalf("state %q stamped %s: a merged case recovers only in its survivor", state, ev)
			}
		}
	}
	for _, state := range []string{"open", "", "unknown"} {
		lc := DeriveLifecycle(CorrTimeFacts{
			WindowStart: b, CreatedAt: b.Add(30 * time.Second), State: state, WindowEnd: b.Add(9 * time.Minute),
		}, ITSMTimeFacts{})
		if _, ok := lc[EvLastObserved]; ok {
			t.Fatalf("state %q stamped last_observed: only a closed case stops being observed", state)
		}
	}
}

func TestDeriveLifecycle_ITSMRecoveryStaysTheOperatorFamily(t *testing.T) {
	b := tBase()
	itsmAt := b.Add(20 * time.Minute)
	lc := DeriveLifecycle(CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(30 * time.Second), Confidence: 0.9,
		State: "closed", WindowEnd: b.Add(9 * time.Minute),
	}, ITSMTimeFacts{Recovered: itsmAt})
	rec := lc[EvRecovered]
	if rec.Source != SrcITSM || !rec.At.Equal(itsmAt) || rec.Confidence != 1 || rec.Kind != KindRestorationField {
		t.Fatalf("ITSM recovery = %+v", rec)
	}
	if got := ClassOf(EvRecovered, rec.Source, MeasurementRef{Kind: rec.Kind}); got != ProvOperatorConfirmed {
		t.Fatalf("an ITSM restoration field is %s, want operator_confirmed", got)
	}
	if _, ok := lc[EvServiceRestored]; ok {
		t.Fatal("an ITSM time stamped the telemetry family")
	}
}

func TestDeriveLifecycle_LastObservedClampsAndFloors(t *testing.T) {
	b := tBase()
	lc := DeriveLifecycle(CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(30 * time.Second), Confidence: 0.9,
		State: "closed", WindowEnd: b.Add(-5 * time.Second),
	}, ITSMTimeFacts{})
	if got := lc[EvLastObserved].At; !got.Equal(b) {
		t.Fatalf("last_observed must clamp to the onset under skew; got %v want %v", got, b)
	}
	lc = DeriveLifecycle(CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(30 * time.Second),
		State: "closed", WindowEnd: b.Add(time.Minute),
	}, ITSMTimeFacts{})
	if got := lc[EvLastObserved].Confidence; got != 0.5 {
		t.Fatalf("a confidence-less object keeps the 0.5 floor, not the 0.7 cap; got %v", got)
	}
	lc = DeriveLifecycle(CorrTimeFacts{
		WindowStart: b, CreatedAt: b.Add(30 * time.Second), Confidence: 0.9, State: "CLOSED",
	}, ITSMTimeFacts{})
	if _, ok := lc[EvLastObserved]; ok {
		t.Fatal("a closed object with no window_end stamped last_observed at a zero time")
	}
}
