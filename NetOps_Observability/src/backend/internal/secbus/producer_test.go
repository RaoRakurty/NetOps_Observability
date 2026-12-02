// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secbus

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/secfindings"
)

// fakeBus is an in-memory Publisher: records calls, and can be told to fail a
// given number of times before succeeding (transient) or forever (persistent).
type fakeBus struct {
	mu        sync.Mutex
	calls     int
	failFirst int  // fail this many attempts, then succeed
	failAll   bool // always fail
	lastTopic string
	lastRecs  []Record
}

func (b *fakeBus) Publish(ctx context.Context, topic string, recs []Record) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.calls++
	if b.failAll || b.calls <= b.failFirst {
		return 0, errors.New("transient bridge error")
	}
	b.lastTopic = topic
	b.lastRecs = recs
	return len(recs), nil
}

func noSleep(context.Context, time.Duration) error { return nil }
func fixedJitter() float64                         { return 0.5 }

func newTestProducer(t *testing.T, pub Publisher, attempts int) *Producer {
	t.Helper()
	p, err := NewProducer(pub,
		WithRetry(attempts, time.Millisecond, 10*time.Millisecond),
		withClock(noSleep, fixedJitter),
	)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestPublish_RightTopicAndKey(t *testing.T) {
	bus := &fakeBus{}
	p := newTestProducer(t, bus, 3)
	n, err := p.Publish(context.Background(), []secfindings.Finding{postureFinding()})
	if err != nil {
		t.Fatalf("Publish: %v", err)
	}
	if n != 1 {
		t.Fatalf("produced = %d, want 1", n)
	}
	if bus.lastTopic != TopicSecurityEvidence {
		t.Errorf("topic = %q, want %q", bus.lastTopic, TopicSecurityEvidence)
	}
	if len(bus.lastRecs) != 1 {
		t.Fatalf("records = %d, want 1", len(bus.lastRecs))
	}
	// Partition key is the tenant (co-partitioning), stable given the finding.
	if bus.lastRecs[0].Key != "tenant-A" {
		t.Errorf("record key = %q, want tenant-A", bus.lastRecs[0].Key)
	}
	ev, ok := bus.lastRecs[0].Value.(EvidenceEvent)
	if !ok {
		t.Fatalf("record value type = %T, want EvidenceEvent", bus.lastRecs[0].Value)
	}
	if ev.EntityID != "dev-77" {
		t.Errorf("event entity_id = %q", ev.EntityID)
	}
	if p.Metrics().Snapshot().Published != 1 {
		t.Errorf("published metric = %d", p.Metrics().Snapshot().Published)
	}
}

// Idempotent event key: re-publishing the same finding yields the same tenant
// key AND the same deterministic native_id (downstream dedups on signal_id).
func TestPublish_StableIdempotentKey(t *testing.T) {
	bus := &fakeBus{}
	p := newTestProducer(t, bus, 1)
	f := postureFinding()
	_, _ = p.Publish(context.Background(), []secfindings.Finding{f})
	first := bus.lastRecs[0]
	_, _ = p.Publish(context.Background(), []secfindings.Finding{f})
	second := bus.lastRecs[0]
	if first.Key != second.Key {
		t.Errorf("partition key not stable: %q vs %q", first.Key, second.Key)
	}
	if first.Value.(EvidenceEvent).NativeID != second.Value.(EvidenceEvent).NativeID {
		t.Errorf("native_id not stable across re-emission")
	}
}

func TestPublish_RetriesTransient(t *testing.T) {
	bus := &fakeBus{failFirst: 2} // fail twice, succeed on the 3rd attempt
	p := newTestProducer(t, bus, 4)
	n, err := p.Publish(context.Background(), []secfindings.Finding{postureFinding()})
	if err != nil {
		t.Fatalf("Publish should have recovered: %v", err)
	}
	if n != 1 {
		t.Errorf("produced = %d, want 1", n)
	}
	if bus.calls != 3 {
		t.Errorf("bus calls = %d, want 3 (2 failures + success)", bus.calls)
	}
	if p.Metrics().Snapshot().Retries != 2 {
		t.Errorf("retries metric = %d, want 2", p.Metrics().Snapshot().Retries)
	}
}

func TestPublish_FailsSafeOnPersistentError(t *testing.T) {
	bus := &fakeBus{failAll: true}
	p := newTestProducer(t, bus, 3)
	n, err := p.Publish(context.Background(), []secfindings.Finding{postureFinding()})
	if err == nil {
		t.Fatal("expected a persistent-failure error")
	}
	if n != 0 {
		t.Errorf("produced = %d on failure, want 0", n)
	}
	if bus.calls != 3 { // bounded: exactly maxTry attempts, never unbounded
		t.Errorf("bus calls = %d, want bounded 3", bus.calls)
	}
	if p.Metrics().Snapshot().Dropped != 1 {
		t.Errorf("dropped metric = %d, want 1 (fail-safe)", p.Metrics().Snapshot().Dropped)
	}
}

func TestPublish_ContextCancelledIsTerminal(t *testing.T) {
	bus := &fakeBus{failAll: true}
	p := newTestProducer(t, bus, 5)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	_, err := p.Publish(ctx, []secfindings.Finding{postureFinding()})
	if !errors.Is(err, context.Canceled) {
		t.Errorf("err = %v, want context.Canceled", err)
	}
	if bus.calls > 1 {
		t.Errorf("bus calls = %d, want no retry loop after cancel", bus.calls)
	}
}

func TestPublish_SkipsUngroundable(t *testing.T) {
	bus := &fakeBus{}
	p := newTestProducer(t, bus, 2)
	bad := secfindings.Finding{Time: time.Now()} // no class, no subject
	good := postureFinding()
	n, err := p.Publish(context.Background(), []secfindings.Finding{bad, good})
	if err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("produced = %d, want 1 (bad skipped)", n)
	}
	if p.Metrics().Snapshot().Skipped != 1 {
		t.Errorf("skipped metric = %d, want 1", p.Metrics().Snapshot().Skipped)
	}
}

func TestPublish_EmptyAndNilPublisher(t *testing.T) {
	if _, err := NewProducer(nil); err == nil {
		t.Error("expected error for nil Publisher")
	}
	bus := &fakeBus{}
	p := newTestProducer(t, bus, 2)
	n, err := p.Publish(context.Background(), nil)
	if err != nil || n != 0 {
		t.Errorf("empty publish = (%d,%v), want (0,nil)", n, err)
	}
	if bus.calls != 0 {
		t.Errorf("bus called %d times for empty batch", bus.calls)
	}
}

// PublisherFunc adapts a bare produceJSON-shaped function without importing it.
func TestPublisherFuncAdapter(t *testing.T) {
	var gotTopic string
	pub := PublisherFunc(func(_ context.Context, topic string, recs []Record) (int, error) {
		gotTopic = topic
		return len(recs), nil
	})
	p := newTestProducer(t, pub, 1)
	if _, err := p.Publish(context.Background(), []secfindings.Finding{postureFinding()}); err != nil {
		t.Fatal(err)
	}
	if gotTopic != TopicSecurityEvidence {
		t.Errorf("func adapter topic = %q", gotTopic)
	}
}

// Golden: pin the exact wire JSON so T2b can rely on the shape, plus round-trip.
func TestGoldenWireShape(t *testing.T) {
	ev, err := FromFinding(exposureFinding())
	if err != nil {
		t.Fatal(err)
	}
	blob, err := json.MarshalIndent(ev, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	// Exact wire shape T2b (the Python consume-and-ground adapter) relies on.
	// native_id carries NO scan id (L-01, 2026-09-03): it is the identity of the
	// finding, stable across scans, so `current=true` and the compliance fold
	// can collapse a rule's history onto its newest verdict. The scan run rides
	// in attrs.scan_id and in cx_finding_id = sha2(native_id|scan_id), which
	// stays per-scan-unique so every verdict keeps its own retained document.
	// Struct fields serialize in declaration order; Go sorts map keys, so attrs
	// order is deterministic. A change here is a wire-contract change — bump
	// SchemaVersion deliberately, never re-baseline this silently.
	const want = `{
  "schema_version": "1",
  "tenant_id": "tenant-B",
  "ts": "2026-08-27T13:30:00Z",
  "kind": "security_exposure",
  "entity_id": "wan-gw",
  "entity_type": "device",
  "entity_tokens": [
    "wan-gw",
    "host:wan-gw",
    "seam:seam-isp-1"
  ],
  "severity": "critical",
  "native_id": "security|security_exposure|exposure|tenant-B|expose-telnet|wan-gw|",
  "cx_finding_id": "16010705b1a7dfcc67df4a3a2804df0a9baf72d46888a9bb14f84f7dce9fe830",
  "seam_id": "seam-isp-1",
  "seam_type": "ISP",
  "internet_facing": true,
  "attrs": {
    "control_id": "expose-telnet",
    "evidence_class": "exposure",
    "internet_facing": true,
    "provider_source": "correlix-netrule",
    "scan_id": "scan-999",
    "seam_id": "seam-isp-1",
    "seam_type": "ISP",
    "status": "Fail",
    "status_id": 3
  }
}`
	if string(blob) != want {
		t.Errorf("golden wire shape drift:\n--- got ---\n%s\n--- want ---\n%s", blob, want)
	}

	// Round-trip: unmarshal back and assert the load-bearing fields survive.
	var back EvidenceEvent
	if err := json.Unmarshal(blob, &back); err != nil {
		t.Fatalf("round-trip unmarshal: %v", err)
	}
	if back.SchemaVersion != "1" || back.Kind != KindExposure || back.EntityID != "wan-gw" {
		t.Errorf("round-trip lost fields: %+v", back)
	}
	if back.NativeID != "security|security_exposure|exposure|tenant-B|expose-telnet|wan-gw|" {
		t.Errorf("native_id = %q", back.NativeID)
	}
	if back.TS != "2026-08-27T13:30:00Z" {
		t.Errorf("ts = %q, want RFC3339 UTC", back.TS)
	}
	// D-09: the STORAGE identity rides the wire too — sha256(native_id|scan_id),
	// the same value the router computes and the sink turns into the document
	// _id. It survives the round trip under the exact name the mapping and
	// secapi.FieldDocID use.
	if back.FindingID != "16010705b1a7dfcc67df4a3a2804df0a9baf72d46888a9bb14f84f7dce9fe830" {
		t.Errorf("cx_finding_id = %q", back.FindingID)
	}
}

// ── only a failing verdict travels on the engine topic (2026-12-02) ─────────

// topicBus records every (topic, record) it accepts.
type topicBus struct {
	mu   sync.Mutex
	sent map[string][]Record
}

func (b *topicBus) Publish(_ context.Context, topic string, recs []Record) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.sent == nil {
		b.sent = map[string][]Record{}
	}
	b.sent[topic] = append(b.sent[topic], recs...)
	return len(recs), nil
}

func withStatus(f secfindings.Finding, id secfindings.StatusID) secfindings.Finding {
	f.SetStatus(id)
	f.ID = id.String()
	return f
}

// TestEngineTopicCarriesOnlyFailingVerdicts: whatever a caller hands the
// engine-topic producer, a Pass / Unknown / NotApplicable / Error verdict is
// produced onto the AUDIT topic (stored, never an engine node) and counted; a
// Fail or Warning, and a clear, stay on the engine topic.
func TestEngineTopicCarriesOnlyFailingVerdicts(t *testing.T) {
	bus := &topicBus{}
	p := newTestProducer(t, bus, 1)
	base := postureFinding()
	findings := []secfindings.Finding{
		withStatus(base, secfindings.StatusFail),
		withStatus(base, secfindings.StatusWarning),
		withStatus(base, secfindings.StatusPass),
		withStatus(base, secfindings.StatusUnknown),
		withStatus(base, secfindings.StatusNotApplicable),
		withStatus(base, secfindings.StatusError),
	}
	n, err := p.Publish(context.Background(), findings)
	if err != nil || n != len(findings) {
		t.Fatalf("Publish = %d, %v; want %d, nil", n, err, len(findings))
	}
	statusOf := func(r Record) string { return r.Value.(EvidenceEvent).Attrs["status"].(string) }
	for _, r := range bus.sent[TopicSecurityEvidence] {
		if s := statusOf(r); s != "Fail" && s != "Warning" {
			t.Errorf("a %s verdict travelled on the engine topic", s)
		}
	}
	if got := len(bus.sent[TopicSecurityEvidence]); got != 2 {
		t.Errorf("engine topic carried %d verdicts, want 2 (Fail, Warning)", got)
	}
	if got := len(bus.sent[TopicSecurityAudit]); got != 4 {
		t.Errorf("audit topic carried %d verdicts, want 4 (Pass, Unknown, NotApplicable, Error)", got)
	}
	if got := p.Metrics().Snapshot().Rerouted; got != 4 {
		t.Errorf("rerouted counter = %d, want 4", got)
	}

	// A clear carries no verdict and always travels on the engine topic.
	clear := ClearEvent(ClearSubject{TenantID: "tenant-A", Kind: KindExposure, NativeID: "nid",
		EntityID: "dev-77", EvidenceClass: secfindings.EvidenceExposure}, time.Now(), "scan-1", time.Time{}, "")
	if !IsEngineEvidence(clear) {
		t.Fatal("a clear must be engine evidence (it closes an announced episode)")
	}

	// The AUDIT producer is never re-routed: it stores what it is given.
	audit := &topicBus{}
	ap, err := NewProducer(audit, WithTopic(TopicSecurityAudit), withClock(noSleep, fixedJitter))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ap.Publish(context.Background(), []secfindings.Finding{withStatus(base, secfindings.StatusFail)}); err != nil {
		t.Fatal(err)
	}
	if len(audit.sent[TopicSecurityAudit]) != 1 || len(audit.sent[TopicSecurityEvidence]) != 0 {
		t.Fatalf("the audit producer re-routed a record: %v", audit.sent)
	}
}

// TestSignalClassIsRefused: the threat-detection lane and its `signal` class
// were retired on 2026-12-02; a finding of that class has no engine kind and
// is refused at the seam, never published.
func TestSignalClassIsRefused(t *testing.T) {
	f := postureFinding()
	f.EvidenceClass = secfindings.EvidenceSignal
	if _, err := FromFinding(f); err == nil {
		t.Fatal("a signal-class finding was converted — the class is retired")
	}
}
