// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"testing"
	"time"

	cp "netops/backend/internal/casepriority"
	"netops/backend/internal/prioritypolicy"
	ps "netops/backend/internal/prioritystore"
	"netops/backend/internal/rca"
)

// ---- fixtures ---------------------------------------------------------------

// Three fault sets with three different levels (pinned below, so a change in
// the rules shows up here rather than as a confusing damping failure).
var (
	faultsP1 = []cp.Fault{{Kind: "DeviceUnreachable", Where: "core-1", Answers: cp.Answers{cp.CoreOrHub: true, cp.PeerDeviceUp: false}}}
	faultsP2 = []cp.Fault{{Kind: "DeviceUnreachable", Where: "edge-7"}} // three open questions: P2, could be P1
	faultsP4 = []cp.Fault{{Kind: "link_state_change", Where: "acc-3 Gi0/3", Answers: cp.Answers{cp.WANLink: false, cp.Uplink: false}}}
)

func TestTheFixturesHaveTheLevelsTheTestsAssume(t *testing.T) {
	for want, f := range map[cp.Level][]cp.Fault{cp.P1: faultsP1, cp.P2: faultsP2, cp.P4: faultsP4} {
		if got := cp.Assess(f).Level; got != want {
			t.Fatalf("fixture for %v assesses %v", want, got)
		}
	}
	if len(cp.Assess(faultsP2).Unknowns) == 0 {
		t.Fatal("faultsP2 must carry open questions")
	}
}

type memKV struct {
	mu   sync.Mutex
	blob []byte
}

func (m *memKV) kv() ps.KV {
	return ps.KV{Key: "case_priorities.json",
		Load: func(string) ([]byte, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.blob == nil {
				return nil, fs.ErrNotExist
			}
			return append([]byte(nil), m.blob...), nil
		},
		Save: func(_ string, b []byte) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.blob = append([]byte(nil), b...)
			return nil
		}}
}

// countingStore wraps a real KV store and counts writes; failRecord / failList
// make it refuse.
type countingStore struct {
	ps.Store
	mu         sync.Mutex
	records    int
	lists      int
	failRecord error
	failList   error
}

func (c *countingStore) Record(ctx context.Context, tenant string, s ps.Subject, a ps.Auto) (ps.Row, bool, error) {
	c.mu.Lock()
	fail := c.failRecord
	if fail == nil {
		c.records++
	}
	c.mu.Unlock()
	if fail != nil {
		return ps.Row{}, false, fail
	}
	return c.Store.Record(ctx, tenant, s, a)
}

func (c *countingStore) List(ctx context.Context, tenant string, cross bool, subjects []ps.Subject) ([]ps.Row, error) {
	c.mu.Lock()
	c.lists++
	fail := c.failList
	c.mu.Unlock()
	if fail != nil {
		return nil, fail
	}
	return c.Store.List(ctx, tenant, cross, subjects)
}

func newStore(t *testing.T) *countingStore {
	t.Helper()
	s, err := ps.NewKVStore((&memKV{}).kv())
	if err != nil {
		t.Fatal(err)
	}
	return &countingStore{Store: s}
}

type fakeLister struct {
	subjects  []Subject
	truncated bool
	err       error
}

func (f *fakeLister) Open(context.Context) ([]Subject, bool, error) {
	return f.subjects, f.truncated, f.err
}

// fakeGatherer answers per subject id; an id in fail returns an error.
type fakeGatherer struct {
	mu     sync.Mutex
	faults map[string][]cp.Fault
	fail   map[string]bool
	calls  []string
	delay  time.Duration
	impact rca.ImpactStates
}

func (g *fakeGatherer) Facts(ctx context.Context, s Subject) (Facts, error) {
	g.mu.Lock()
	g.calls = append(g.calls, s.Tenant+"/"+s.Ref.ID)
	f, failed, d, impact := g.faults[s.Ref.ID], g.fail[s.Ref.ID], g.delay, g.impact
	g.mu.Unlock()
	if d > 0 {
		select {
		case <-time.After(d):
		case <-ctx.Done():
			return Facts{}, ctx.Err()
		}
	}
	if failed {
		return Facts{}, errors.New("slice read failed")
	}
	return Facts{Faults: f, Impact: impact}, nil
}

func (g *fakeGatherer) set(id string, f []cp.Fault) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.faults[id] = f
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time          { return c.t }
func (c *clock) advance(d time.Duration) { c.t = c.t.Add(d) }
func newClock() *clock                   { return &clock{t: time.Date(2026, 12, 19, 12, 0, 0, 0, time.UTC)} }
func caseSubject(tenant, id string) Subject {
	return Subject{Tenant: tenant, Ref: ps.Subject{Kind: ps.KindCase, ID: id}, Version: "1"}
}

const (
	idA = "0f8d5d6e-aaaa-4bbb-8ccc-000000000001"
	idB = "0f8d5d6e-aaaa-4bbb-8ccc-000000000002"
	idC = "0f8d5d6e-aaaa-4bbb-8ccc-000000000003"
)

func level(t *testing.T, st ps.Store, tenant, id string) cp.Level {
	t.Helper()
	r, ok, err := st.Get(context.Background(), tenant, false, ps.Subject{Kind: ps.KindCase, ID: id})
	if err != nil || !ok {
		t.Fatalf("no row for %s/%s: ok=%v err=%v", tenant, id, ok, err)
	}
	return r.Auto.Level
}

func evaluator(t *testing.T, l Lister, g Gatherer, st Store, c *clock, cfg Config) *Evaluator {
	t.Helper()
	cfg.Now, cfg.RulesRev = c.now, "test-rev"
	e, err := New(l, g, st, cfg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// ---- tests ------------------------------------------------------------------

func TestNewNeedsEverySeam(t *testing.T) {
	if _, err := New(nil, &fakeGatherer{}, newStore(t), Config{}); err == nil {
		t.Fatal("nil lister accepted")
	}
	if _, err := New(&fakeLister{}, nil, newStore(t), Config{}); err == nil {
		t.Fatal("nil gatherer accepted")
	}
	if _, err := New(&fakeLister{}, &fakeGatherer{}, nil, Config{}); err == nil {
		t.Fatal("nil store accepted")
	}
}

func TestATickRecordsTheAssessedLevel(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1, idB: faultsP4}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA), caseSubject("acme", idB)}}, g, st, c, Config{})
	rep := e.Tick(context.Background())
	if rep.Assessed != 2 || rep.Written[WriteChanged] != 2 {
		t.Fatalf("report %+v", rep)
	}
	if got := level(t, st, "acme", idA); got != cp.P1 {
		t.Fatalf("A = %v", got)
	}
	if got := level(t, st, "acme", idB); got != cp.P4 {
		t.Fatalf("B = %v", got)
	}
	r, _, _ := st.Get(context.Background(), "acme", false, ps.Subject{Kind: ps.KindCase, ID: idA})
	if r.Auto.RulesRev != "test-rev" || r.Set != nil || !r.Auto.ComputedAt.Equal(c.t) {
		t.Fatalf("row %+v", r)
	}
}

func TestAFailedReadIsNeverWrittenAsAQuieterLevel(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1}, fail: map[string]bool{}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	e.Tick(context.Background())
	writes := st.records

	// The facts can no longer be read, for longer than the damping window and
	// the refresh: the row must keep P1 and must not be rewritten.
	g.mu.Lock()
	g.fail[idA] = true
	g.mu.Unlock()
	for i := 0; i < 30; i++ {
		c.advance(time.Minute)
		if rep := e.Tick(context.Background()); rep.Skipped[SkipGatherFailed] != 1 {
			t.Fatalf("tick %d: %+v", i, rep)
		}
	}
	if st.records != writes {
		t.Fatalf("a failed read wrote the row (%d → %d writes)", writes, st.records)
	}
	if got := level(t, st, "acme", idA); got != cp.P1 {
		t.Fatalf("level after failed reads = %v", got)
	}
}

func TestALevelFallsOnlyAfterTheWindow(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{Window: 10 * time.Minute})
	e.Tick(context.Background())

	g.set(idA, faultsP4)
	for i := 1; i < 10; i++ {
		c.advance(time.Minute)
		e.Tick(context.Background())
		if got := level(t, st, "acme", idA); got != cp.P1 {
			t.Fatalf("minute %d: fell to %v inside the window", i, got)
		}
	}
	c.advance(time.Minute) // the P1 observation is now 10 minutes old
	e.Tick(context.Background())
	if got := level(t, st, "acme", idA); got != cp.P4 {
		t.Fatalf("after the window = %v, want P4", got)
	}
}

func TestOneQuietPollInsideAnOutageChangesNothing(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	e.Tick(context.Background())
	for _, f := range [][]cp.Fault{faultsP4, faultsP1, nil, faultsP1} {
		c.advance(time.Minute)
		g.set(idA, f)
		e.Tick(context.Background())
		if got := level(t, st, "acme", idA); got != cp.P1 {
			t.Fatalf("level moved to %v on a single quiet poll", got)
		}
	}
	r, _, _ := st.Get(context.Background(), "acme", false, ps.Subject{Kind: ps.KindCase, ID: idA})
	if r.Revision != 1 {
		t.Fatalf("revision %d: the level was rewritten during the outage", r.Revision)
	}
}

func TestALevelRisesAtOnce(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP4}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	e.Tick(context.Background())
	c.advance(time.Minute)
	g.set(idA, faultsP1)
	e.Tick(context.Background())
	if got := level(t, st, "acme", idA); got != cp.P1 {
		t.Fatalf("rise waited: %v", got)
	}
}

func TestNotAssessedNeverHidesALevelInTheWindow(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP2}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	e.Tick(context.Background())
	c.advance(time.Minute)
	g.set(idA, []cp.Fault{{Kind: "no_rule_reads_this_kind"}})
	e.Tick(context.Background())
	if got := level(t, st, "acme", idA); got != cp.P2 {
		t.Fatalf("an unclassified poll replaced P2 with %v", got)
	}
}

func TestAnUnchangedRowIsNotRewrittenUntilTheRefresh(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP2}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{Refresh: 15 * time.Minute})
	e.Tick(context.Background())
	for i := 1; i < 15; i++ {
		c.advance(time.Minute)
		if rep := e.Tick(context.Background()); rep.Written[WriteNone] != 1 {
			t.Fatalf("minute %d: %+v", i, rep)
		}
	}
	if st.records != 1 {
		t.Fatalf("%d writes for an unchanged case", st.records)
	}
	c.advance(time.Minute)
	if rep := e.Tick(context.Background()); rep.Written[WriteRefresh] != 1 {
		t.Fatalf("no refresh after 15 minutes: %+v", rep)
	}
}

func TestChangedReasoningAtTheSameLevelIsWritten(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP2}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	e.Tick(context.Background())
	c.advance(time.Minute)
	g.set(idA, []cp.Fault{{Kind: "DeviceUnreachable", Where: "edge-8"}}) // same level, another device
	if rep := e.Tick(context.Background()); rep.Written[WriteReasoning] != 1 {
		t.Fatalf("%+v", rep)
	}
	r, _, _ := st.Get(context.Background(), "acme", false, ps.Subject{Kind: ps.KindCase, ID: idA})
	if !strings.Contains(r.Auto.Reason, "edge-8") {
		t.Fatalf("reason not updated: %q", r.Auto.Reason)
	}
}

func TestARestartReadsTheStoreInsteadOfRewritingIt(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1}}
	l := &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}
	evaluator(t, l, g, st, c, Config{}).Tick(context.Background())

	// A new process, two minutes later; the facts have already eased.
	c.advance(2 * time.Minute)
	g.set(idA, faultsP4)
	e2 := evaluator(t, l, g, st, c, Config{})
	e2.Tick(context.Background())
	if got := level(t, st, "acme", idA); got != cp.P1 {
		t.Fatalf("a restart dropped the damping: %v", got)
	}
	if st.records != 1 {
		t.Fatalf("restart rewrote the row (%d writes)", st.records)
	}
}

func TestTheSubjectCapsAreCountedAndStable(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{}}
	var subjects []Subject
	for i := 0; i < 5; i++ {
		for _, tenant := range []string{"globex", "acme"} {
			id := fmt.Sprintf("0f8d5d6e-aaaa-4bbb-8ccc-%012d", i)
			g.faults[id] = faultsP4
			subjects = append(subjects, caseSubject(tenant, id))
		}
	}
	e := evaluator(t, &fakeLister{subjects: subjects, truncated: true}, g, st, c, Config{MaxSubjects: 6, MaxPerTenant: 3})
	rep := e.Tick(context.Background())
	// acme: 3 assessed, 2 over its tenant cap; globex: 3 assessed, 2 over the total cap.
	if rep.Assessed != 6 || rep.Skipped[SkipTenantCap] != 2 || rep.Skipped[SkipSubjectCap] != 2 || rep.Skipped[SkipListTruncated] != 1 {
		t.Fatalf("%+v", rep)
	}
	first := append([]string(nil), g.calls...)
	g.calls = nil
	c.advance(time.Minute)
	e.Tick(context.Background())
	if strings.Join(first, ",") != strings.Join(g.calls, ",") {
		t.Fatalf("the capped set moved between ticks:\n%v\n%v", first, g.calls)
	}
	e2 := evaluator(t, &fakeLister{subjects: subjects}, g, newStore(t), c, Config{MaxSubjects: 4, MaxPerTenant: 3})
	if rep := e2.Tick(context.Background()); rep.Assessed != 4 || rep.Skipped[SkipSubjectCap]+rep.Skipped[SkipTenantCap] != 6 {
		t.Fatalf("%+v", rep)
	}
}

func TestTheBudgetStopsATickAndCountsTheRest(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP4, idB: faultsP4, idC: faultsP4}, delay: 30 * time.Millisecond}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA), caseSubject("acme", idB), caseSubject("acme", idC)}},
		g, st, c, Config{Budget: 45 * time.Millisecond})
	rep := e.Tick(context.Background())
	if rep.Assessed+rep.Skipped[SkipGatherFailed]+rep.Skipped[SkipBudget] != 3 || rep.Skipped[SkipBudget] == 0 {
		t.Fatalf("%+v", rep)
	}
}

func TestInvalidSubjectsAreRefused(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP4}}
	bad := []Subject{
		{Tenant: "*", Ref: ps.Subject{Kind: ps.KindCase, ID: idA}},
		{Tenant: "__all__", Ref: ps.Subject{Kind: ps.KindCase, ID: idA}},
		{Tenant: "acme", Ref: ps.Subject{Kind: "alert", ID: idA}},
		{Tenant: "acme", Ref: ps.Subject{Kind: ps.KindCase, ID: "../x"}},
	}
	e := evaluator(t, &fakeLister{subjects: bad}, g, st, c, Config{})
	rep := e.Tick(context.Background())
	if rep.Skipped[SkipInvalid] != 4 || rep.Assessed != 0 || st.records != 0 {
		t.Fatalf("%+v writes=%d", rep, st.records)
	}
}

// §3a: each subject is written under its own tenant, and the same case id in
// two tenants is two rows with their own levels.
func TestEachSubjectIsWrittenUnderItsOwnTenant(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &tenantGatherer{byTenant: map[string][]cp.Fault{"acme": faultsP1, "globex": faultsP4}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA), caseSubject("Globex", idA), caseSubject("", idB)}}, g, st, c, Config{})
	e.Tick(context.Background())
	if got := level(t, st, "acme", idA); got != cp.P1 {
		t.Fatalf("acme = %v", got)
	}
	if got := level(t, st, "globex", idA); got != cp.P4 {
		t.Fatalf("globex = %v", got)
	}
	if _, ok, _ := st.Get(context.Background(), "acme", false, ps.Subject{Kind: ps.KindCase, ID: idB}); ok {
		t.Fatal("the platform's case was written under acme")
	}
	if _, ok, _ := st.Get(context.Background(), "", false, ps.Subject{Kind: ps.KindCase, ID: idB}); !ok {
		t.Fatal("the platform's case was not written under the platform realm")
	}
	for _, call := range g.calls {
		if call != "acme" && call != "globex" && call != "global" {
			t.Fatalf("gatherer called with tenant %q (not canonical)", call)
		}
	}
}

type tenantGatherer struct {
	byTenant map[string][]cp.Fault
	calls    []string
}

func (g *tenantGatherer) Facts(_ context.Context, s Subject) (Facts, error) {
	g.calls = append(g.calls, s.Tenant)
	return Facts{Faults: g.byTenant[s.Tenant]}, nil
}

func TestAWriteFailureIsCountedAndRetried(t *testing.T) {
	c, st := newClock(), newStore(t)
	st.failRecord = errors.New("store down")
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	if rep := e.Tick(context.Background()); rep.Skipped[SkipWriteFailed] != 1 {
		t.Fatalf("%+v", rep)
	}
	st.failRecord = nil
	c.advance(time.Minute)
	if rep := e.Tick(context.Background()); rep.Written[WriteChanged] != 1 {
		t.Fatalf("not retried: %+v", rep)
	}
}

func TestAListFailureWritesNothing(t *testing.T) {
	c, st := newClock(), newStore(t)
	e := evaluator(t, &fakeLister{err: errors.New("clickhouse down")}, &fakeGatherer{}, st, c, Config{})
	rep := e.Tick(context.Background())
	if rep.ListError == nil || st.records != 0 {
		t.Fatalf("%+v", rep)
	}
	var b bytes.Buffer
	if err := e.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "netops_case_priority_eval_list_errors_total 1\n") ||
		!strings.Contains(b.String(), "netops_case_priority_eval_last_success_timestamp_seconds 0\n") {
		t.Fatalf("metrics:\n%s", b.String())
	}
}

func TestClosedSubjectsAreForgottenAfterTheWindow(t *testing.T) {
	c, st := newClock(), newStore(t)
	l := &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}
	e := evaluator(t, l, &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP2}}, st, c, Config{})
	e.Tick(context.Background())
	l.subjects = nil
	c.advance(time.Minute)
	e.Tick(context.Background())
	if len(e.subjects) != 1 {
		t.Fatal("forgot a just-closed case inside the window")
	}
	c.advance(10 * time.Minute)
	e.Tick(context.Background())
	if len(e.subjects) != 0 {
		t.Fatalf("still holds %d closed subjects", len(e.subjects))
	}
}

func TestMetricsNameEveryLevelReasonAndOutcome(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1, idB: faultsP2}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA), caseSubject("acme", idB)}}, g, st, c, Config{})
	e.Tick(context.Background())
	var b bytes.Buffer
	if err := e.WriteMetrics(&b); err != nil {
		t.Fatal(err)
	}
	out := b.String()
	for _, want := range []string{
		`netops_case_priority_eval_level{level="P1"} 1`,
		`netops_case_priority_eval_level{level="P2"} 1`,
		`netops_case_priority_eval_level{level="none"} 0`,
		`netops_case_priority_eval_subjects{kind="case"} 2`,
		`netops_case_priority_eval_subjects{kind="incident"} 0`,
		`netops_case_priority_eval_writes_total{outcome="level_changed"} 2`,
		`netops_case_priority_eval_skipped_total{reason="gather_failed"} 0`,
		`netops_case_priority_eval_unknown_total{question="core_or_hub"} 1`,
	} {
		if !strings.Contains(out, want+"\n") {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "netops_case_priority_eval_last_success_timestamp_seconds 0\n") {
		t.Error("a full tick did not record success")
	}
}

func TestRunStopsWithTheContext(t *testing.T) {
	c, st := newClock(), newStore(t)
	e := evaluator(t, &fakeLister{}, &fakeGatherer{}, st, c, Config{})
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.Run(ctx, 5*time.Millisecond); close(done) }()
	time.Sleep(20 * time.Millisecond)
	cancel()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("Run did not return after cancel")
	}
}

// Shadow: the business priority is recorded beside the technical level, which
// still drives every surface.
func TestBusinessPriorityIsRecordedBesideTheTechnicalLevel(t *testing.T) {
	c, st := newClock(), newStore(t)
	g := &fakeGatherer{faults: map[string][]cp.Fault{idA: faultsP1}}
	e := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	row := func() ps.Row {
		t.Helper()
		r, ok, err := st.Get(context.Background(), "acme", false, ps.Subject{Kind: ps.KindCase, ID: idA})
		if err != nil || !ok {
			t.Fatalf("no row: %v", err)
		}
		return r
	}
	e.Tick(context.Background())
	r := row()
	if r.Auto.Level != cp.P1 || r.Effective() != cp.P1 {
		t.Fatalf("the technical level moved: %+v", r.Auto)
	}
	if b := r.Auto.Business; b.Level != cp.P2 || !b.Held || b.Basis != prioritypolicy.NotMeasured || b.Rev != prioritypolicy.Rev {
		t.Fatalf("a P1 without measured impact: %+v", b)
	}
	var m strings.Builder
	if err := e.WriteMetrics(&m); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`netops_case_priority_eval_level{level="P1"} 1`, `netops_case_priority_eval_business_level{level="P2"} 1`,
		`netops_case_priority_eval_held{impact_basis="not_measured"} 1`} {
		if !strings.Contains(m.String(), want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	// Impact becomes measured: same technical level, so no new revision, but the
	// decision is written at once.
	g.impact = rca.ImpactStates{RealUser: rca.ImpactDetected}
	c.advance(time.Minute)
	if rep := e.Tick(context.Background()); rep.Written[WriteReasoning] != 1 {
		t.Fatalf("the new impact was not written: %+v", rep)
	}
	r2 := row()
	if b := r2.Auto.Business; b.Level != cp.P1 || b.Held || b.Basis != prioritypolicy.RealUserDetected {
		t.Fatalf("a P1 with measured impact: %+v", b)
	}
	if r2.Revision != r.Revision {
		t.Fatalf("a shadow change bumped the revision a person's edit checks: %d -> %d", r.Revision, r2.Revision)
	}
	// Nothing changed: nothing is written, also after a restart.
	c.advance(time.Minute)
	if rep := e.Tick(context.Background()); rep.Written[WriteNone] != 1 {
		t.Fatalf("rewrote an unchanged decision: %+v", rep)
	}
	e2 := evaluator(t, &fakeLister{subjects: []Subject{caseSubject("acme", idA)}}, g, st, c, Config{})
	if rep := e2.Tick(context.Background()); rep.Written[WriteNone] != 1 {
		t.Fatalf("a restart rewrote an unchanged decision: %+v", rep)
	}
}
