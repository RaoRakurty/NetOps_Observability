// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

var base = time.Date(2026, 6, 24, 12, 0, 0, 0, time.UTC)

func at(sec int) time.Time { return base.Add(time.Duration(sec) * time.Second) }

func obs(sec int) EventStamp { return EventStamp{At: at(sec), Source: SrcObserved, Confidence: 1} }

// fullLifecycle: a clean incident with every phase observed, monotonically ordered.
func fullLifecycle() Lifecycle {
	return Lifecycle{
		EvImpactStarted:        obs(0),
		EvFirstSignal:          obs(5),
		EvDetected:             obs(10),
		EvCorrelationCompleted: obs(20),
		EvRootDomainIdentified: obs(25),
		EvOwnerIdentified:      obs(30),
		EvEvidenceReady:        obs(35),
		EvTicketCreated:        obs(40),
		EvAcknowledged:         obs(70),
		EvMitigated:            obs(100),
		EvRecovered:            obs(120),
		EvClosed:               obs(300),
	}
}

func metricByName(ms []TimeMetric, n MetricName) TimeMetric {
	for _, m := range ms {
		if m.Name == n {
			return m
		}
	}
	return TimeMetric{}
}

// Test 7/8/6/5: each metric uses its EXACT start/end pair (no cross-wiring).
func TestMetricFormulas(t *testing.T) {
	ms := ComputeTimeMetrics(fullLifecycle(), "v1", base)
	cases := []struct {
		name           MetricName
		wantMs         int64
		wantStart, end EventType
	}{
		{MetricTTD, 10_000, EvImpactStarted, EvDetected},           // 10s
		{MetricTTC, 15_000, EvFirstSignal, EvCorrelationCompleted}, // 20−5
		{MetricTTI, 20_000, EvFirstSignal, EvRootDomainIdentified}, // 25−5  (the differentiator)
		{MetricTTE, 30_000, EvFirstSignal, EvEvidenceReady},        // 35−5
		{MetricTTA, 30_000, EvTicketCreated, EvAcknowledged},       // 70−40 (NOT impact→ack)
		{MetricTTM, 90_000, EvDetected, EvMitigated},               // 100−10
		{MetricTTRRecovery, 120_000, EvImpactStarted, EvRecovered}, // 120−0
		{MetricTTRResolution, 300_000, EvImpactStarted, EvClosed},  // 300−0
	}
	for _, c := range cases {
		m := metricByName(ms, c.name)
		if !m.Complete {
			t.Fatalf("%s: incomplete, want complete", c.name)
		}
		if m.DurationMs != c.wantMs {
			t.Errorf("%s: duration %d ms, want %d", c.name, m.DurationMs, c.wantMs)
		}
		if m.StartEvent != c.wantStart || m.EndEvent != c.end {
			t.Errorf("%s: events (%s→%s), want (%s→%s)", c.name, m.StartEvent, m.EndEvent, c.wantStart, c.end)
		}
	}
}

// Test 5: recovery and resolution are DISTINCT (recovered ≠ closed).
func TestRecoveryVsResolutionDistinct(t *testing.T) {
	ms := ComputeTimeMetrics(fullLifecycle(), "v1", base)
	rec := metricByName(ms, MetricTTRRecovery)
	res := metricByName(ms, MetricTTRResolution)
	if rec.DurationMs == res.DurationMs {
		t.Fatalf("recovery (%d) and resolution (%d) must differ", rec.DurationMs, res.DurationMs)
	}
	if rec.EndEvent != EvRecovered || res.EndEvent != EvClosed {
		t.Fatalf("recovery must end at recovered, resolution at closed; got %s / %s", rec.EndEvent, res.EndEvent)
	}
}

// Test 3: a missing start/end yields an INCOMPLETE metric naming the gap — never a 0.
func TestMissingTimestampsAreIncompleteNotZero(t *testing.T) {
	lc := Lifecycle{EvFirstSignal: obs(5), EvCorrelationCompleted: obs(20)} // only TTC computable
	ms := ComputeTimeMetrics(lc, "v1", base)

	ttc := metricByName(ms, MetricTTC)
	if !ttc.Complete || ttc.DurationMs != 15_000 {
		t.Fatalf("TTC should compute: %+v", ttc)
	}
	tti := metricByName(ms, MetricTTI)
	if tti.Complete {
		t.Fatalf("TTI must be incomplete (no root_domain_identified)")
	}
	if tti.DurationMs != 0 || tti.MissingEvent != string(EvRootDomainIdentified) {
		t.Fatalf("incomplete TTI must name missing event and not fake a duration: %+v", tti)
	}
	tta := metricByName(ms, MetricTTA)
	if tta.Complete || tta.MissingEvent != string(EvTicketCreated) {
		t.Fatalf("TTA must be incomplete with missing ticket_created: %+v", tta)
	}
}

// Test 4: an inferred impact-start flags is_inferred and propagates min confidence.
func TestInferredImpactFlaggedAndConfidencePropagated(t *testing.T) {
	lc := Lifecycle{
		EvFirstSignal: {At: at(5), Source: SrcObserved, Confidence: 0.8}, // impact inferred from this
		EvDetected:    {At: at(10), Source: SrcObserved, Confidence: 1.0},
		EvRecovered:   {At: at(120), Source: SrcObserved, Confidence: 1.0},
	}
	ms := ComputeTimeMetrics(lc, "v1", base)

	ttd := metricByName(ms, MetricTTD)
	if !ttd.Complete || !ttd.IsInferred {
		t.Fatalf("TTD on inferred impact must be complete+inferred: %+v", ttd)
	}
	if ttd.StartEvent != EvImpactStarted {
		t.Fatalf("TTD start_event must stay impact_started (what it means): %s", ttd.StartEvent)
	}
	if ttd.DurationMs != 5_000 { // detected(10) − inferred impact(=first_signal 5)
		t.Fatalf("TTD duration %d, want 5000", ttd.DurationMs)
	}
	if ttd.Confidence != 0.8 {
		t.Fatalf("confidence must propagate min(0.8,1.0)=0.8, got %v", ttd.Confidence)
	}
	rec := metricByName(ms, MetricTTRRecovery)
	if !rec.IsInferred {
		t.Fatalf("recovery from inferred impact must be flagged inferred")
	}
}

// Determinism (supports test 1's idempotency at the calc layer): same input → same output.
func TestComputeIsDeterministic(t *testing.T) {
	lc := fullLifecycle()
	// Compare by serialized value (TimeMetric holds *time.Time pointers, so == would
	// compare addresses, not values).
	aJSON, _ := json.Marshal(ComputeTimeMetrics(lc, "v1", base))
	bJSON, _ := json.Marshal(ComputeTimeMetrics(lc, "v1", base))
	if string(aJSON) != string(bJSON) {
		t.Fatalf("non-deterministic:\n%s\n%s", aJSON, bJSON)
	}
}

// Negative durations (clock skew) clamp to 0 but stay complete — no nonsense negatives.
func TestNegativeDurationClampsToZero(t *testing.T) {
	lc := Lifecycle{EvFirstSignal: obs(20), EvCorrelationCompleted: obs(5)} // end before start
	ttc := metricByName(ComputeTimeMetrics(lc, "v1", base), MetricTTC)
	if !ttc.Complete || ttc.DurationMs != 0 {
		t.Fatalf("skewed TTC should clamp to 0 and stay complete: %+v", ttc)
	}
}

// THE CONTRADICTION FIX: an ISP-owned, isolated incident with evidence still missing
// must read EVIDENCE bottleneck — NOT provider_repair (the bug the owner caught).
func TestBottleneckEvidenceBeforeProviderRepair(t *testing.T) {
	lc := Lifecycle{
		EvFirstSignal: obs(5), EvDetected: obs(10),
		EvRootDomainIdentified: obs(25), EvOwnerIdentified: obs(30),
	}
	d, msg := DeriveCurrentBottleneck(lc, DriverContext{EvidenceMissing: true, Owner: "isp", Fault: "confirmed"})
	if d != DriverEvidence {
		t.Fatalf("evidence-missing ISP incident: bottleneck = %s, want evidence_bundle (NOT provider_repair)", d)
	}
	if !strings.Contains(msg, "evidence readiness") {
		t.Fatalf("message should mention evidence readiness: %q", msg)
	}
}

// A suspected fault has no verified place and no named owner. The time panel said "SD-WAN
// provider-owned seam isolated" for a case whose report says "Location not verified".
func TestASuspectedFaultIsNeverCalledIsolatedOrOwned(t *testing.T) {
	var lc Lifecycle
	for _, fault := range []string{"suspected", "observed", ""} {
		lc = Lifecycle{EvFirstSignal: obs(5), EvDetected: obs(10), EvRootDomainIdentified: obs(25)}
		for i, ev := range []EventType{EvDetected, EvOwnerIdentified, EvEvidenceReady, EvTicketCreated, EvAcknowledged} {
			lc[ev] = obs(30)
			_, msg := DeriveCurrentBottleneck(lc, DriverContext{Owner: "sdwan_vendor", WorkflowConnected: true, Fault: fault})
			if msg == "" || strings.Contains(msg, "isolated") || strings.Contains(msg, "owned") || strings.Contains(msg, "SD-WAN provider") {
				t.Errorf("step %d of a fault called %q: %q", i, fault, msg)
			}
			if says := strings.Contains(msg, "suspected"); says && fault != "suspected" {
				t.Errorf("step %d of a fault called %q suspects one: %q", i, fault, msg)
			}
		}
	}
	d, msg := DeriveCurrentBottleneck(lc, DriverContext{Owner: "sdwan_vendor", WorkflowConnected: true, Fault: "confirmed"})
	if d != DriverProviderRepair || !strings.Contains(msg, "SD-WAN provider-owned seam isolated") {
		t.Errorf("a confirmed fault keeps its words: %s %q", d, msg)
	}
}

// The phase walk: provider_repair only AFTER evidence + ticket + acknowledgement.
func TestBottleneckPhaseWalk(t *testing.T) {
	base := Lifecycle{
		EvFirstSignal: obs(5), EvDetected: obs(10),
		EvRootDomainIdentified: obs(25), EvOwnerIdentified: obs(30), EvEvidenceReady: obs(35),
	}
	ctx := DriverContext{Owner: "isp", WorkflowConnected: true}

	// evidence ready, no ticket → ticket_creation
	if d, _ := DeriveCurrentBottleneck(base, ctx); d != DriverTicketCreation {
		t.Fatalf("evidence ready, no ticket → %s, want ticket_creation", d)
	}
	// ticket created, no ack → acknowledgement
	base[EvTicketCreated] = obs(40)
	if d, _ := DeriveCurrentBottleneck(base, ctx); d != DriverAcknowledgement {
		t.Fatalf("ticket, no ack → %s, want acknowledgement", d)
	}
	// acknowledged, provider, not recovered → provider_repair (FINALLY valid)
	base[EvAcknowledged] = obs(70)
	if d, _ := DeriveCurrentBottleneck(base, ctx); d != DriverProviderRepair {
		t.Fatalf("acked provider, no recovery → %s, want provider_repair", d)
	}
	// recovered, not closed → closure
	base[EvRecovered] = obs(120)
	if d, _ := DeriveCurrentBottleneck(base, ctx); d != DriverClosure {
		t.Fatalf("recovered, not closed → %s, want closure", d)
	}
	// closed → resolved
	base[EvClosed] = obs(300)
	if d, _ := DeriveCurrentBottleneck(base, ctx); d != DriverResolved {
		t.Fatalf("closed → %s, want resolved", d)
	}
}

// Not isolated yet → root isolation bottleneck.
func TestBottleneckRootIsolation(t *testing.T) {
	d, _ := DeriveCurrentBottleneck(Lifecycle{EvFirstSignal: obs(5), EvDetected: obs(10)}, DriverContext{})
	if d != DriverRootIsolation {
		t.Fatalf("not isolated → %s, want root_isolation", d)
	}
}

// Evidence ready but NO workflow connected → workflow_not_connected (honest), not a
// fabricated ticket phase.
func TestBottleneckWorkflowNotConnected(t *testing.T) {
	lc := Lifecycle{
		EvFirstSignal: obs(5), EvDetected: obs(10), EvRootDomainIdentified: obs(25),
		EvOwnerIdentified: obs(30), EvEvidenceReady: obs(35),
	}
	d, _ := DeriveCurrentBottleneck(lc, DriverContext{Owner: "isp", WorkflowConnected: false})
	if d != DriverWorkflow {
		t.Fatalf("evidence ready, no workflow → %s, want workflow_not_connected", d)
	}
}

// ── driver copy for an ENGINE-INFERRED recovery ──────────────────────────────
//
// Before the v2 mapping, an unlinked-workflow incident fell to
// workflow_not_connected with "a service recovery signal is required to confirm
// recovery" — which, once the engine's own close supplies a recovery stamp, is
// simply false. These pin BOTH halves: the driver moves to closure, and the copy
// names the source so a proxy never reads as a measurement.

func inferredRec(sec int) EventStamp {
	return EventStamp{At: at(sec), Source: SrcInferred, Confidence: inferredRecoveryMaxConfidence}
}

func TestBottleneckInferredRecoveryNoWorkflowIsClosureNotWorkflow(t *testing.T) {
	lc := Lifecycle{
		EvFirstSignal: obs(5), EvDetected: obs(10), EvRootDomainIdentified: obs(25),
		EvOwnerIdentified: obs(30), EvEvidenceReady: obs(35),
		EvRecovered: inferredRec(120),
	}
	d, msg := DeriveCurrentBottleneck(lc, DriverContext{Owner: "isp", WorkflowConnected: false})
	if d != DriverClosure {
		t.Fatalf("engine-recovered, no ticket → %s, want closure (the service DID come back)", d)
	}
	if strings.Contains(msg, "recovery signal is required") || strings.Contains(msg, "ticket, recovery and closure require") {
		t.Fatalf("message still claims recovery evidence is missing after the engine supplied it: %q", msg)
	}
	if !strings.Contains(msg, "recovery not measured") {
		t.Fatalf("an INFERRED recovery must name its source in the copy: %q", msg)
	}
	if !strings.Contains(msg, "closure") {
		t.Fatalf("the outstanding phase (ticket closure) must still be stated: %q", msg)
	}
}

func TestBottleneckInferredRecoveryWithTicketIsClosure(t *testing.T) {
	lc := Lifecycle{
		EvFirstSignal: obs(5), EvDetected: obs(10), EvRootDomainIdentified: obs(25),
		EvOwnerIdentified: obs(30), EvEvidenceReady: obs(35),
		EvTicketCreated: obs(40), EvAcknowledged: obs(70), EvRecovered: inferredRec(120),
	}
	d, msg := DeriveCurrentBottleneck(lc, DriverContext{Owner: "isp", WorkflowConnected: true})
	if d != DriverClosure {
		t.Fatalf("engine-recovered, acked, not closed → %s, want closure", d)
	}
	if !strings.Contains(msg, "recovery not measured") {
		t.Fatalf("inferred recovery must be named as inferred: %q", msg)
	}
}

// An OBSERVED/ITSM recovery keeps the original copy verbatim — the new branch may
// not leak "engine" wording onto a workflow-confirmed recovery.
func TestBottleneckObservedRecoveryCopyUnchanged(t *testing.T) {
	lc := Lifecycle{
		EvFirstSignal: obs(5), EvDetected: obs(10), EvRootDomainIdentified: obs(25),
		EvOwnerIdentified: obs(30), EvEvidenceReady: obs(35),
		EvTicketCreated: obs(40), EvAcknowledged: obs(70),
		EvRecovered: EventStamp{At: at(120), Source: SrcITSM, Confidence: 1},
	}
	d, msg := DeriveCurrentBottleneck(lc, DriverContext{Owner: "isp", WorkflowConnected: true})
	if d != DriverClosure || msg != "Service recovered; waiting for ticket closure." {
		t.Fatalf("ITSM-recovered copy changed: %s / %q", d, msg)
	}
}

// The provider-repair clock must STOP once the engine says the symptoms stopped:
// an acked provider incident that recovered is no longer "waiting on the carrier".
func TestBottleneckInferredRecoveryEndsProviderRepair(t *testing.T) {
	lc := Lifecycle{
		EvFirstSignal: obs(5), EvDetected: obs(10), EvRootDomainIdentified: obs(25),
		EvOwnerIdentified: obs(30), EvEvidenceReady: obs(35),
		EvTicketCreated: obs(40), EvAcknowledged: obs(70), EvRecovered: inferredRec(120),
	}
	if d, _ := DeriveCurrentBottleneck(lc, DriverContext{Owner: "carrier", WorkflowConnected: true}); d == DriverProviderRepair {
		t.Fatal("provider_repair must not survive a recovery stamp — the repair clock ended")
	}
}
