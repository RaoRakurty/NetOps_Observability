// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// close_test.go — owner O11 (2026-12-01): when a root cause closes, notify
// everywhere and auto-resolve only pages. Covers the pure decision, the full
// lifecycle through the outbox worker (closed → settled → ONE note / resolve;
// a flap → nothing; merged → survivor only), retry and dead-letter behaviour,
// the resolve → re-create cycle guard, and §3a (each close stamped with and
// visible to its own tenant only).

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	corrA   = "aaaaaaaa-0000-4000-8000-000000000001"
	corrB   = "bbbbbbbb-0000-4000-8000-000000000002"
	corrSur = "cccccccc-0000-4000-8000-000000000003"
)

var closeT0 = time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)

// closeAdapter is a fake destination recording every call.
type closeAdapter struct {
	mu       sync.Mutex
	name     string
	notes    []string
	resolves int
	resolved []string // the note each resolve carried
	updates  int
	creates  int
	noteErr  error
}

func (a *closeAdapter) Name() string                                    { return a.name }
func (a *closeAdapter) ValidateConfig(SystemConfig) error               { return nil }
func (a *closeAdapter) HealthCheck(context.Context, SystemConfig) error { return nil }
func (a *closeAdapter) CreateIncident(context.Context, SystemConfig, Payload) (Ref, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.creates++
	return Ref{Number: "INC9", SysID: "sys9"}, nil
}
func (a *closeAdapter) UpdateIncident(context.Context, SystemConfig, Ref, Payload) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.updates++
	return nil
}
func (a *closeAdapter) AddWorkNote(_ context.Context, _ SystemConfig, _ Ref, note string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.noteErr != nil {
		return a.noteErr
	}
	a.notes = append(a.notes, note)
	return nil
}
func (a *closeAdapter) ResolveIncident(_ context.Context, _ SystemConfig, _ Ref, note string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.resolves++
	a.resolved = append(a.resolved, note)
	return nil
}
func (a *closeAdapter) LookupByCorrelationID(context.Context, SystemConfig, string) (Ref, bool, error) {
	return Ref{}, false, nil
}
func (a *closeAdapter) FetchIncident(context.Context, SystemConfig, Ref) (RemoteIncident, bool, error) {
	return RemoteIncident{}, false, nil
}

// fakeStates is a mutable object-state table the sweeper reads.
type fakeStates struct {
	mu    sync.Mutex
	rows  map[string]ObjectState
	err   error
	asked [][]string
}

func (f *fakeStates) read(_ context.Context, ids []string) (map[string]ObjectState, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.asked = append(f.asked, append([]string(nil), ids...))
	if f.err != nil {
		return nil, f.err
	}
	out := map[string]ObjectState{}
	for _, id := range ids {
		if st, ok := f.rows[id]; ok {
			out[id] = st
		}
	}
	return out, nil
}

func (f *fakeStates) set(id string, st ObjectState) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.rows[id] = st
}

type closeRig struct {
	t        *testing.T
	store    *MemStore
	states   *fakeStates
	sweeper  *CloseSweeper
	worker   *Worker
	adapters map[string]*closeAdapter
	counters *CloseCounters
}

func newCloseRig(t *testing.T) *closeRig {
	t.Helper()
	r := &closeRig{t: t, store: NewMemStore(), states: &fakeStates{rows: map[string]ObjectState{}},
		adapters: map[string]*closeAdapter{}, counters: &CloseCounters{}}
	r.sweeper = NewCloseSweeper(CloseSweeperConfig{
		Store: r.store, Read: r.states.read, Settle: DefaultCloseSettle, Counters: r.counters,
		EvidenceURL: func(id string) string { return "https://correlix.example/app/correlations/" + id },
	})
	resolve := func(_ context.Context, tenant, system string) (SystemConfig, bool, error) {
		return SystemConfig{System: system, TenantID: tenant, InstanceURL: "https://" + system + ".example"}, true, nil
	}
	r.worker = NewWorker(r.store, resolve, nil, nil)
	for _, sys := range TicketSystems {
		a := &closeAdapter{name: sys}
		r.adapters[sys] = a
		r.worker.RegisterAdapter(sys, a)
	}
	return r
}

func (r *closeRig) link(tenant, corr, system, status string) {
	r.t.Helper()
	if err := r.store.PutLink(context.Background(), Link{TenantID: tenant, CorrObjectID: corr, ExternalSystem: system,
		SysID: "sys-" + corr[:4] + "-" + system, TicketNumber: "T-" + corr[:4], Status: status}); err != nil {
		r.t.Fatal(err)
	}
}

func (r *closeRig) sweep(now time.Time) int {
	r.t.Helper()
	n, err := r.sweeper.Tick(context.Background(), now)
	if err != nil {
		r.t.Fatalf("close sweep: %v", err)
	}
	return n
}

// drain runs the worker until nothing is due. The memory outbox claims by the
// wall clock, so the worker runs on it too (the sweep's clock is the test's).
func (r *closeRig) drain(_ time.Time) {
	r.t.Helper()
	for i := 0; i < 20; i++ {
		n, err := r.worker.Tick(context.Background(), time.Now().UTC())
		if err != nil {
			r.t.Fatalf("worker tick: %v", err)
		}
		if n == 0 {
			return
		}
	}
}

// makeDue moves every retrying row's next attempt into the past.
func (r *closeRig) makeDue() {
	r.t.Helper()
	rows, _, err := r.store.ListOutbox(context.Background(), "", true, MaxPage, 0)
	if err != nil {
		r.t.Fatal(err)
	}
	for _, it := range rows {
		if it.Status == "retrying" {
			it.NextRetryAt = time.Now().UTC().Add(-time.Second)
			if err := r.store.FinishOutbox(context.Background(), it); err != nil {
				r.t.Fatal(err)
			}
		}
	}
}

func (r *closeRig) outbox(tenant string) []OutboxItem {
	r.t.Helper()
	rows, _, err := r.store.ListOutbox(context.Background(), tenant, false, MaxPage, 0)
	if err != nil {
		r.t.Fatal(err)
	}
	return rows
}

func (r *closeRig) linkStatus(tenant, corr, system string) string {
	r.t.Helper()
	l, ok, err := r.store.GetLink(context.Background(), tenant, false, corr, system)
	if err != nil || !ok {
		r.t.Fatalf("link %s/%s: ok=%v err=%v", corr, system, ok, err)
	}
	return l.Status
}

func closedAt(tenant string, at time.Time) ObjectState {
	return ObjectState{Found: true, Tenant: tenant, State: "closed", ChangedAt: at}
}

func TestDecideCloseAction(t *testing.T) {
	live := Link{TenantID: "t_a", CorrObjectID: corrA, ExternalSystem: "servicenow", SysID: "s1", Status: "open"}
	settled := closeT0.Add(DefaultCloseSettle)
	cases := []struct {
		name   string
		link   Link
		st     ObjectState
		now    time.Time
		action string
		reason string
	}{
		{"closed and settled → note", live, closedAt("t_a", closeT0), settled, ActionCloseNote, CloseReasonClosed},
		{"one second short of the window → wait", live, closedAt("t_a", closeT0), settled.Add(-time.Second), "", CloseReasonSettling},
		{"still open", live, ObjectState{Found: true, Tenant: "t_a", State: "open", ChangedAt: closeT0}, settled, "", CloseReasonOpen},
		{"merged away → the survivor carries it", live, ObjectState{Found: true, Tenant: "t_a", State: "merged", MergedInto: corrSur, ChangedAt: closeT0}, settled, "", CloseReasonMerged},
		{"object unknown", live, ObjectState{}, settled, "", CloseReasonUnknown},
		{"another tenant's row", live, closedAt("t_b", closeT0), settled, "", CloseReasonTenantMismatch},
		{"no close time", live, ObjectState{Found: true, Tenant: "t_a", State: "closed"}, settled, "", CloseReasonNoCloseTime},
		{"already cleared", func() Link { l := live; l.Status = LinkStatusCleared; return l }(), closedAt("t_a", closeT0), settled, "", CloseReasonNotLive},
		{"resolved by a person", func() Link { l := live; l.Status = "resolved"; return l }(), closedAt("t_a", closeT0), settled, "", CloseReasonNotLive},
		{"never filed (pending)", func() Link { l := live; l.Status = "pending"; return l }(), closedAt("t_a", closeT0), settled, "", CloseReasonNotLive},
		{"no ticket id", func() Link { l := live; l.SysID = ""; return l }(), closedAt("t_a", closeT0), settled, "", CloseReasonNotLive},
		{"pagerduty → nothing: a quiet object is not a recovered one", func() Link { l := live; l.ExternalSystem = "pagerduty"; return l }(), closedAt("t_a", closeT0), settled, "", CloseReasonRecoveryNotVerified},
		{"pagerduty settling → still settling", func() Link { l := live; l.ExternalSystem = "pagerduty"; return l }(), closedAt("t_a", closeT0), settled.Add(-time.Second), "", CloseReasonSettling},
		{"global link, platform row", Link{TenantID: "global", CorrObjectID: corrA, ExternalSystem: "jira", SysID: "1", Status: "updated"}, closedAt("", closeT0), settled, ActionCloseNote, CloseReasonClosed},
	}
	for _, c := range cases {
		got := DecideCloseAction(c.link, c.st, c.now, DefaultCloseSettle)
		if got.Action != c.action || got.Reason != c.reason {
			t.Errorf("%s: got %+v, want action=%q reason=%q", c.name, got, c.action, c.reason)
		}
	}
	for sys, want := range map[string]string{"servicenow": ActionCloseNote, "jira": ActionCloseNote, "slack": ActionCloseNote,
		"teams": ActionCloseNote, "pagerduty": "", "": ActionCloseNote} {
		if got := CloseActionFor(sys); got != want {
			t.Errorf("CloseActionFor(%q) = %q, want %q", sys, got, want)
		}
	}
}

func TestCloseNoteText(t *testing.T) {
	n := CloseNote{ClosedAt: closeT0, EvidenceURL: "https://c.example/app/correlations/x"}
	if got := n.Text(); got != "No longer observed: Correlix closed this case at 2026-12-01 10:00 UTC because its evidence went quiet. Recovery was not verified, so this is not a resolution; Correlix evidence: https://c.example/app/correlations/x" {
		t.Fatalf("note = %q", got)
	}
	// Policy 1: the note never claims the fault cleared or recovered.
	for _, bad := range []string{"cleared", "Cleared", "recovered", "resolved", "restored"} {
		if strings.Contains(n.Text(), bad) {
			t.Errorf("note claims recovery (%q): %q", bad, n.Text())
		}
	}
	if got := (CloseNote{}).Text(); !strings.HasPrefix(got, "No longer observed: Correlix closed this case at an unrecorded time") || strings.Contains(got, "evidence:") {
		t.Fatalf("empty note = %q", got)
	}
}

// The whole lifecycle for an ITSM ticket: closed → (settling: nothing) →
// settled → ONE close note, link cleared, never resolved; later sweeps and
// replays send nothing more.
func TestCloseLifecycleServiceNowNotesOnceAndNeverResolves(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "servicenow", "updated")
	r.states.set(corrA, closedAt("t_a", closeT0))

	if n := r.sweep(closeT0.Add(5 * time.Minute)); n != 0 {
		t.Fatalf("settling: enqueued %d, want 0", n)
	}
	if len(r.outbox("t_a")) != 0 {
		t.Fatal("nothing may be queued inside the settle window")
	}
	settled := closeT0.Add(DefaultCloseSettle + time.Minute)
	if n := r.sweep(settled); n != 1 {
		t.Fatalf("settled: enqueued %d, want 1", n)
	}
	// A second sweep before the worker ran: the idempotency key collapses it.
	if n := r.sweep(settled); n != 0 {
		t.Fatalf("re-sweep while queued: enqueued %d, want 0", n)
	}
	r.drain(settled)
	sn := r.adapters["servicenow"]
	if len(sn.notes) != 1 || sn.resolves != 0 || sn.updates != 0 || sn.creates != 0 {
		t.Fatalf("servicenow calls: notes=%d resolves=%d updates=%d creates=%d, want exactly one note",
			len(sn.notes), sn.resolves, sn.updates, sn.creates)
	}
	want := "No longer observed: Correlix closed this case at 2026-12-01 10:00 UTC because its evidence went quiet. Recovery was not verified, so this is not a resolution; Correlix evidence: https://correlix.example/app/correlations/" + corrA
	if sn.notes[0] != want {
		t.Fatalf("note = %q\nwant  %q", sn.notes[0], want)
	}
	if st := r.linkStatus("t_a", corrA, "servicenow"); st != LinkStatusCleared {
		t.Fatalf("link status = %q, want cleared", st)
	}
	// The cleared ticket is still a live ticket at the destination.
	l, _, _ := r.store.GetLink(context.Background(), "t_a", false, corrA, "servicenow")
	if !l.Open() {
		t.Fatal("a cleared ticket stays open at the destination until a person closes it")
	}
	for i := 0; i < 3; i++ {
		if n := r.sweep(settled.Add(time.Duration(i) * time.Hour)); n != 0 {
			t.Fatalf("sweep %d after the note enqueued %d", i, n)
		}
	}
	r.drain(settled.Add(4 * time.Hour))
	if len(sn.notes) != 1 {
		t.Fatalf("notes = %d after replays, want 1", len(sn.notes))
	}
	audit, _, _ := r.store.ListAudit(context.Background(), "t_a", false, corrA, MaxPage, 0)
	if len(audit) != 1 || audit[0].Action != ActionCloseNote || audit[0].Result != "ok" || audit[0].NewStatus != LinkStatusCleared {
		t.Fatalf("audit = %+v, want one ok close_note → cleared", audit)
	}
}

func TestCloseLifecycleEveryDestination(t *testing.T) {
	r := newCloseRig(t)
	for _, sys := range TicketSystems {
		r.link("t_a", corrA, sys, "open")
	}
	r.states.set(corrA, closedAt("t_a", closeT0))
	now := closeT0.Add(DefaultCloseSettle)
	if n := r.sweep(now); n != len(TicketSystems)-1 {
		t.Fatalf("enqueued %d, want one per note-carrying destination (%d)", n, len(TicketSystems)-1)
	}
	r.drain(now)
	for _, sys := range []string{"servicenow", "jira", "slack", "teams"} {
		a := r.adapters[sys]
		if len(a.notes) != 1 || a.resolves != 0 {
			t.Errorf("%s: notes=%d resolves=%d, want one note and no resolve", sys, len(a.notes), a.resolves)
		}
		if st := r.linkStatus("t_a", corrA, sys); st != LinkStatusCleared {
			t.Errorf("%s link = %q, want cleared", sys, st)
		}
	}
	// Policy 1 (2026-12-20): a quiet object never resolves a page. The page
	// stays open and the link stays live; the hold is counted.
	pd := r.adapters["pagerduty"]
	if pd.resolves != 0 || len(pd.notes) != 0 {
		t.Fatalf("pagerduty: resolves=%d notes=%d, want nothing", pd.resolves, len(pd.notes))
	}
	if st := r.linkStatus("t_a", corrA, "pagerduty"); st != "open" {
		t.Fatalf("pagerduty link = %q, want still open", st)
	}
	if r.counters.RecoveryNotVerified.Load() == 0 {
		t.Fatal("the held page was not counted")
	}
	if n := r.sweep(now.Add(time.Hour)); n != 0 {
		t.Fatalf("a later sweep enqueued %d", n)
	}
}

// A flap: the object was closed, but by the time the window ends it is open
// again (the engine re-adopted it). Nothing is sent — no close-then-reopen.
func TestCloseFlapSendsNothing(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "servicenow", "open")
	r.link("t_a", corrA, "pagerduty", "open")
	r.states.set(corrA, closedAt("t_a", closeT0))
	r.sweep(closeT0.Add(10 * time.Minute)) // settling
	r.states.set(corrA, ObjectState{Found: true, Tenant: "t_a", State: "open", ChangedAt: closeT0.Add(11 * time.Minute)})
	for _, at := range []time.Duration{DefaultCloseSettle, 2 * DefaultCloseSettle, 3 * time.Hour} {
		if n := r.sweep(closeT0.Add(at)); n != 0 {
			t.Fatalf("flap at +%s enqueued %d", at, n)
		}
	}
	// Closed AGAIN later: the window restarts from the new close.
	reclosed := closeT0.Add(time.Hour)
	r.states.set(corrA, closedAt("t_a", reclosed))
	if n := r.sweep(reclosed.Add(DefaultCloseSettle - time.Second)); n != 0 {
		t.Fatalf("re-close inside its own window enqueued %d", n)
	}
	if n := r.sweep(reclosed.Add(DefaultCloseSettle)); n != 1 {
		t.Fatalf("re-close settled: enqueued %d, want 1 (the note; the page is never resolved)", n)
	}
}

// Merged objects are never acted on; the survivor closes on its own.
func TestCloseMergedActsOnSurvivorOnly(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "servicenow", "open")   // filed on the object that merged away
	r.link("t_a", corrSur, "servicenow", "open") // the survivor's own ticket
	r.states.set(corrA, ObjectState{Found: true, Tenant: "t_a", State: "merged", MergedInto: corrSur, ChangedAt: closeT0})
	r.states.set(corrSur, closedAt("t_a", closeT0))
	now := closeT0.Add(DefaultCloseSettle)
	if n := r.sweep(now); n != 1 {
		t.Fatalf("enqueued %d, want 1 (the survivor only)", n)
	}
	for _, it := range r.outbox("t_a") {
		if it.CorrObjectID != corrSur {
			t.Fatalf("a close was queued for the merged object %s", it.CorrObjectID)
		}
	}
	r.drain(now)
	if got := r.linkStatus("t_a", corrA, "servicenow"); got != "open" {
		t.Fatalf("merged object's link = %q, want untouched", got)
	}
}

// Retry then dead letter: a refused note is retried with backoff, gives up
// after max_retries, and is NOT re-sent by later sweeps (the dead letter stays
// visible instead of re-asking a destination that refused it every minute).
func TestCloseRetryThenDeadLetterIsNotResent(t *testing.T) {
	r := newCloseRig(t)
	r.worker.SetMaxRetries(2)
	r.link("t_a", corrA, "jira", "open")
	r.adapters["jira"].noteErr = errors.New("jira: 503")
	r.states.set(corrA, closedAt("t_a", closeT0))
	now := closeT0.Add(DefaultCloseSettle)
	r.sweep(now)
	r.drain(now)
	rows := r.outbox("t_a")
	if len(rows) != 1 || rows[0].Status != "retrying" || rows[0].RetryCount != 1 {
		t.Fatalf("after one refusal: %+v, want one retrying row", rows)
	}
	r.makeDue() // the backoff has passed → second refusal → dead letter
	r.drain(now)
	rows = r.outbox("t_a")
	if rows[0].Status != "dead_letter" {
		t.Fatalf("status = %q, want dead_letter", rows[0].Status)
	}
	if got := r.linkStatus("t_a", corrA, "jira"); got != "open" {
		t.Fatalf("link = %q: a refused note must not mark the ticket cleared", got)
	}
	r.adapters["jira"].noteErr = nil
	for i := 0; i < 3; i++ {
		if n := r.sweep(now.Add(3*time.Hour + time.Duration(i)*time.Minute)); n != 0 {
			t.Fatalf("sweep revived a dead-lettered close (enqueued %d)", n)
		}
	}
	if rows = r.outbox("t_a"); len(rows) != 1 || rows[0].Status != "dead_letter" {
		t.Fatalf("outbox = %+v, want the one dead letter", rows)
	}
	if r.counters.AlreadyTried.Load() == 0 {
		t.Fatal("the skipped re-send must be counted")
	}
}

func TestClosePermanentRefusalDeadLettersAtOnce(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "servicenow", "open")
	r.adapters["servicenow"].noteErr = PermanentDeliveryError{errors.New("403 forbidden")}
	r.states.set(corrA, closedAt("t_a", closeT0))
	now := closeT0.Add(DefaultCloseSettle)
	r.sweep(now)
	r.drain(now)
	if rows := r.outbox("t_a"); len(rows) != 1 || rows[0].Status != "dead_letter" || rows[0].RetryCount != 0 {
		t.Fatalf("outbox = %+v, want an immediate dead letter", rows)
	}
}

// The resolve → re-create loop (Fable risk): after the close note, a person
// resolves the ServiceNow ticket and the inbound sync marks the link resolved.
// With flap suppression at 0 the policy alone would file the cause again; the
// closed-object gate must stop it, and a queued create/update must no-op.
func TestCloseNoteNeverStartsAResolveRecreateCycle(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "servicenow", "open")
	r.states.set(corrA, closedAt("t_a", closeT0))
	now := closeT0.Add(DefaultCloseSettle)
	r.sweep(now)
	r.drain(now)

	// A person resolves it in ServiceNow; the inbound sync reflects that.
	sy := NewStateSyncer(r.store, func(_ context.Context, tenant, system string) (SystemConfig, bool, error) {
		return SystemConfig{System: system, TenantID: tenant, InstanceURL: "https://sn.example"}, true, nil
	})
	sy.SetAdapterForTest("servicenow", &stubFetchAdapter{inc: RemoteIncident{State: SnowStateResolved, ResolvedAt: now.Add(time.Minute)}})
	if _, err := sy.Tick(context.Background(), now.Add(2*time.Minute)); err != nil {
		t.Fatal(err)
	}
	link, _, _ := r.store.GetLink(context.Background(), "t_a", false, corrA, "servicenow")
	if link.Status != "resolved" {
		t.Fatalf("inbound sync did not move the cleared link on: %q", link.Status)
	}

	policy := DefaultIncidentPolicy("t_a")
	policy.SuppressFlappingSeconds = 0
	facts := CorrFacts{Verdict: "confirmed", Confidence: 0.9, PeakSeverity: "crit", HasAffectedEntity: true,
		WindowStart: closeT0.Add(-time.Hour), WindowEnd: closeT0}
	build := func() Payload { return Payload{CorrObjectID: corrA, Title: "t", Verdict: "confirmed"} }
	// Precondition: without the gate this IS a re-create.
	if !EvalDecision(facts, policy, &link, now.Add(3*time.Minute)).Create {
		t.Fatal("precondition: the policy alone would re-file a resolved link with flap suppression 0")
	}
	facts.ObjectState = "closed"
	if act := DecideSweepAction(facts, policy, &link, now.Add(3*time.Minute), build); act.Kind != "" {
		t.Fatalf("a closed root cause produced %q — the resolve → re-create cycle is open", act.Kind)
	}
	facts.ObjectState = "merged"
	if act := DecideSweepAction(facts, policy, &link, now.Add(3*time.Minute), build); act.Kind != "" {
		t.Fatalf("a merged root cause produced %q", act.Kind)
	}
	if n := r.sweep(now.Add(time.Hour)); n != 0 {
		t.Fatalf("close sweep re-acted on a resolved ticket (%d)", n)
	}
	r.drain(now.Add(time.Hour))
	if a := r.adapters["servicenow"]; a.creates != 0 || len(a.notes) != 1 {
		t.Fatalf("servicenow: creates=%d notes=%d, want 0 creates and the one note", a.creates, len(a.notes))
	}
}

// A create or update queued before the close must not follow the close note.
func TestStaleCreateAndUpdateAfterCloseAreNoops(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "servicenow", LinkStatusCleared)
	ctx := context.Background()
	p := Payload{CorrObjectID: corrA, ExternalSystem: "servicenow", Title: "t", Verdict: "confirmed", Summary: "s2"}
	if _, err := EnqueueUpdate(ctx, r.store, "t_a", "servicenow", p); err != nil {
		t.Fatal(err)
	}
	if _, err := r.store.EnqueueOutbox(ctx, OutboxItem{TenantID: "t_a", ID: "c1", CorrObjectID: corrA, ExternalSystem: "servicenow",
		Action: "create", IdempotencyKey: "stale-create", Payload: payloadToMap(p), Status: "pending"}); err != nil {
		t.Fatal(err)
	}
	r.drain(closeT0)
	a := r.adapters["servicenow"]
	if a.updates != 0 || a.creates != 0 {
		t.Fatalf("updates=%d creates=%d after the close note, want none", a.updates, a.creates)
	}
	if st := r.linkStatus("t_a", corrA, "servicenow"); st != LinkStatusCleared {
		t.Fatalf("link = %q, want still cleared", st)
	}
	audit, _, _ := r.store.ListAudit(ctx, "t_a", false, corrA, MaxPage, 0)
	got := map[string]string{}
	for _, e := range audit {
		got[e.Action] = e.Result
	}
	if got["update"] != "noop_stale_after_close" || got["create"] != "noop_duplicate" {
		t.Fatalf("audit results = %v", got)
	}
}

// A replayed close_note on an already-cleared or resolved link is an audited
// no-op, never a second note.
func TestCloseNoteReplayIsANoop(t *testing.T) {
	for _, status := range []string{LinkStatusCleared, "resolved", "closed"} {
		r := newCloseRig(t)
		r.link("t_a", corrA, "servicenow", status)
		l, _, _ := r.store.GetLink(context.Background(), "t_a", false, corrA, "servicenow")
		if _, err := EnqueueClose(context.Background(), r.store, l, ActionCloseNote, CloseNote{ClosedAt: closeT0}); err != nil {
			t.Fatal(err)
		}
		r.drain(closeT0)
		if n := len(r.adapters["servicenow"].notes); n != 0 {
			t.Fatalf("%s: replayed note sent %d times", status, n)
		}
		if rows := r.outbox("t_a"); len(rows) != 1 || rows[0].Status != "sent" {
			t.Fatalf("%s: outbox = %+v, want one sent (no-op) row", status, rows)
		}
	}
}

func TestCloseSweepGuards(t *testing.T) {
	t.Run("tenant mismatch refused and counted", func(t *testing.T) {
		r := newCloseRig(t)
		r.link("t_a", corrA, "servicenow", "open")
		r.states.set(corrA, closedAt("t_b", closeT0))
		if n := r.sweep(closeT0.Add(DefaultCloseSettle)); n != 0 {
			t.Fatalf("enqueued %d for a foreign-owned object", n)
		}
		if r.counters.TenantMismatch.Load() != 1 {
			t.Fatal("tenant mismatch not counted")
		}
	})
	t.Run("unconnected destination skipped", func(t *testing.T) {
		r := newCloseRig(t)
		r.sweeper.hasConn = func(_, system string) bool { return system != "jira" }
		r.link("t_a", corrA, "jira", "open")
		r.link("t_a", corrA, "servicenow", "open")
		r.states.set(corrA, closedAt("t_a", closeT0))
		if n := r.sweep(closeT0.Add(DefaultCloseSettle)); n != 1 {
			t.Fatalf("enqueued %d, want 1 (jira has no connection)", n)
		}
	})
	t.Run("state read failure is an error, nothing queued", func(t *testing.T) {
		r := newCloseRig(t)
		r.link("t_a", corrA, "servicenow", "open")
		r.states.err = errors.New("clickhouse down")
		if _, err := r.sweeper.Tick(context.Background(), closeT0.Add(time.Hour)); err == nil {
			t.Fatal("a failed state read must be reported")
		}
		if len(r.outbox("t_a")) != 0 || r.counters.Failures.Load() != 1 {
			t.Fatal("a failed read must queue nothing and be counted")
		}
	})
	t.Run("reader rows it was not asked for are ignored", func(t *testing.T) {
		r := newCloseRig(t)
		r.link("t_a", corrA, "servicenow", "open")
		r.sweeper.read = func(context.Context, []string) (map[string]ObjectState, error) {
			return map[string]ObjectState{corrB: closedAt("t_a", closeT0)}, nil
		}
		if n := r.sweep(closeT0.Add(time.Hour)); n != 0 {
			t.Fatalf("enqueued %d off an unrequested row", n)
		}
	})
	t.Run("unwired sweeper is dormant", func(t *testing.T) {
		if n, err := NewCloseSweeper(CloseSweeperConfig{}).Tick(context.Background(), closeT0); n != 0 || err != nil {
			t.Fatalf("n=%d err=%v", n, err)
		}
	})
	t.Run("bad settle falls back to the quiesce window", func(t *testing.T) {
		for _, d := range []time.Duration{-time.Second, MaxCloseSettle + time.Second} {
			if got := NewCloseSweeper(CloseSweeperConfig{Settle: d}).settle; got != DefaultCloseSettle {
				t.Fatalf("settle %s → %s", d, got)
			}
		}
	})
	t.Run("unknown close action refused", func(t *testing.T) {
		if _, err := EnqueueClose(context.Background(), NewMemStore(), Link{TenantID: "t_a"}, "close", CloseNote{}); err == nil {
			t.Fatal("unknown action accepted")
		}
	})
}

// The sweep pages through the live set without starving any link.
func TestCloseSweepRotatesPages(t *testing.T) {
	r := newCloseRig(t)
	r.sweeper.page = 2
	ids := []string{
		"10000000-0000-4000-8000-000000000001", "20000000-0000-4000-8000-000000000002",
		"30000000-0000-4000-8000-000000000003", "40000000-0000-4000-8000-000000000004",
		"50000000-0000-4000-8000-000000000005",
	}
	for _, id := range ids {
		r.link("t_a", id, "servicenow", "open")
		r.states.set(id, closedAt("t_a", closeT0))
	}
	now := closeT0.Add(DefaultCloseSettle)
	total := 0
	for i := 0; i < 3; i++ {
		total += r.sweep(now)
	}
	if total != len(ids) {
		t.Fatalf("three pages of 2 enqueued %d, want all %d", total, len(ids))
	}
	if r.sweeper.offset != 0 {
		t.Fatalf("offset %d after the short last page, want 0", r.sweeper.offset)
	}
}

// §3a: each close is stamped with its link's own tenant and is invisible to
// the other tenant.
func TestCloseIsTenantIsolated(t *testing.T) {
	r := newCloseRig(t)
	r.link("t_a", corrA, "servicenow", "open")
	r.link("t_b", corrB, "servicenow", "open")
	r.states.set(corrA, closedAt("t_a", closeT0))
	r.states.set(corrB, closedAt("t_b", closeT0))
	now := closeT0.Add(DefaultCloseSettle)
	if n := r.sweep(now); n != 2 {
		t.Fatalf("enqueued %d, want 2", n)
	}
	for tenant, corr := range map[string]string{"t_a": corrA, "t_b": corrB} {
		rows := r.outbox(tenant)
		if len(rows) != 1 || rows[0].TenantID != tenant || rows[0].CorrObjectID != corr {
			t.Fatalf("%s outbox = %+v, want only its own close", tenant, rows)
		}
	}
	r.drain(now)
	if _, ok, _ := r.store.GetLink(context.Background(), "t_b", false, corrA, "servicenow"); ok {
		t.Fatal("tenant B can read tenant A's link")
	}
	audit, _, _ := r.store.ListAudit(context.Background(), "t_b", false, corrA, MaxPage, 0)
	if len(audit) != 0 {
		t.Fatalf("tenant B sees tenant A's close audit: %+v", audit)
	}
}

func TestListLiveLinksOrderAndScope(t *testing.T) {
	st := NewMemStore()
	ctx := context.Background()
	for _, l := range []Link{
		{TenantID: "t_b", CorrObjectID: "b1", ExternalSystem: "jira", SysID: "1", Status: "open"},
		{TenantID: "t_a", CorrObjectID: "a1", ExternalSystem: "servicenow", SysID: "2", Status: "updated"},
		{TenantID: "t_a", CorrObjectID: "a2", ExternalSystem: "servicenow", SysID: "3", Status: LinkStatusCleared},
		{TenantID: "t_a", CorrObjectID: "a3", ExternalSystem: "servicenow", SysID: "", Status: "open"},
		{TenantID: "t_a", CorrObjectID: "a4", ExternalSystem: "servicenow", SysID: "4", Status: "resolved"},
	} {
		if err := st.PutLink(ctx, l); err != nil {
			t.Fatal(err)
		}
	}
	got, err := st.ListLiveLinks(ctx, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 2 || got[0].CorrObjectID != "a1" || got[1].CorrObjectID != "b1" {
		t.Fatalf("live links = %+v, want a1 then b1 (live, filed, stable order)", got)
	}
	page2, _ := st.ListLiveLinks(ctx, 1, 1)
	if len(page2) != 1 || page2[0].CorrObjectID != "b1" {
		t.Fatalf("page 2 = %+v", page2)
	}
	// A cleared link is still polled by the inbound sync (a person may yet
	// resolve it at the destination).
	if !syncableLink(Link{SysID: "x", Status: LinkStatusCleared}, time.Time{}) {
		t.Fatal("a cleared link must stay syncable")
	}
}

// Slack and Teams cannot thread from a webhook: the close is ONE follow-up
// that names the original problem and links the evidence, sent through the
// worker's ClearedPoster path — never a new "Opened" alert.
func TestCloseChatDestinationsPostOneClearedFollowUp(t *testing.T) {
	slack := newFakeSlackHook()
	defer slack.srv.Close()
	teams := newFakeTeamsHook(t)
	st := NewMemStore()
	resolve := func(_ context.Context, tenant, system string) (SystemConfig, bool, error) {
		if system == "slack" {
			return slack.cfg(tenant), true, nil
		}
		return teams.cfg(tenant), true, nil
	}
	w := NewWorker(st, resolve, nil, nil)
	w.RegisterAdapter("slack", NewSlackAdapterWithClient(slack.srv.Client()))
	w.RegisterAdapter("teams", NewTeamsAdapterWithClient(teams.srv.Client()))
	ctx := context.Background()
	evid := "https://correlix.example/app/correlations/" + corrA
	for _, sys := range []string{"slack", "teams"} {
		l := Link{TenantID: "t_a", CorrObjectID: corrA, ExternalSystem: sys, SysID: DedupeKey("t_a", corrA, sys), Status: "open"}
		if err := st.PutLink(ctx, l); err != nil {
			t.Fatal(err)
		}
		if _, err := EnqueueClose(ctx, st, l, ActionCloseNote, CloseNote{ClosedAt: closeT0, EvidenceURL: evid, ProblemID: "P-AAAAAA"}); err != nil {
			t.Fatal(err)
		}
	}
	for i := 0; i < 5; i++ {
		if n, err := w.Tick(ctx, time.Now().UTC()); err != nil || n == 0 {
			break
		}
	}
	slack.mu.Lock()
	sb := slack.bodies
	slack.mu.Unlock()
	if len(sb) != 1 {
		t.Fatalf("slack posts = %d, want exactly one follow-up", len(sb))
	}
	text := asString(sb[0]["text"])
	for _, want := range []string{"No longer observed", "P-AAAAAA", "Correlix closed this case at 2026-12-01 10:00 UTC", "Recovery was not verified", evid} {
		if !strings.Contains(text, want) {
			t.Errorf("slack follow-up %q lacks %q", text, want)
		}
	}
	if strings.Contains(text, "Opened") || sb[0]["attachments"] != nil {
		t.Errorf("the follow-up must not look like a new alert: %v", sb[0])
	}
	teams.mu.Lock()
	tb := teams.bodies
	teams.mu.Unlock()
	if len(tb) != 1 {
		t.Fatalf("teams posts = %d, want exactly one follow-up", len(tb))
	}
	for _, want := range []string{"No longer observed", "P-AAAAAA", "Correlix closed this case at 2026-12-01 10:00 UTC", "Recovery was not verified", evid} {
		if !strings.Contains(tb[0], want) {
			t.Errorf("teams card lacks %q: %s", want, tb[0])
		}
	}
	// The title is not painted green: green reads as "recovered" (policy 1).
	if !strings.Contains(tb[0], `"color":"warning"`) {
		t.Errorf("teams follow-up must use the warning accent: %s", tb[0])
	}
	// Policy 1: neither post may say the problem cleared, resolved or recovered.
	for name, body := range map[string]string{"slack": text, "teams": tb[0]} {
		for _, bad := range []string{"Cleared", "cleared", "Resolved", "recovered", ":white_check_mark:"} {
			if strings.Contains(body, bad) {
				t.Errorf("%s follow-up claims recovery (%q): %s", name, bad, body)
			}
		}
	}
	for _, sys := range []string{"slack", "teams"} {
		if l, _, _ := st.GetLink(ctx, "t_a", false, corrA, sys); l.Status != LinkStatusCleared {
			t.Errorf("%s link = %q, want cleared", sys, l.Status)
		}
	}
	// A failing webhook is a refusal the outbox retries, not a silent drop.
	slack.status = 500
	l := Link{TenantID: "t_a", CorrObjectID: corrB, ExternalSystem: "slack", SysID: DedupeKey("t_a", corrB, "slack"), Status: "open"}
	if err := st.PutLink(ctx, l); err != nil {
		t.Fatal(err)
	}
	if _, err := EnqueueClose(ctx, st, l, ActionCloseNote, CloseNote{ClosedAt: closeT0}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.Tick(ctx, time.Now().UTC()); err != nil {
		t.Fatal(err)
	}
	rows, _, _ := st.ListOutbox(ctx, "t_a", false, MaxPage, 0)
	for _, it := range rows {
		if it.CorrObjectID == corrB && (it.Status != "retrying" || it.LastError == "") {
			t.Fatalf("a refused follow-up = %+v, want retrying with the refusal", it)
		}
	}
}
