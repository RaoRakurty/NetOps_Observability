// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package timeintel

import (
	"context"
	"testing"
	"time"
)

const (
	recA = "aaaaaaaa-0000-4000-8000-00000000000a"
	recB = "bbbbbbbb-0000-4000-8000-00000000000b"
	recC = "cccccccc-0000-4000-8000-00000000000c"
)

func recStore(now time.Time) *MemRecoveryStore {
	m := NewMemRecoveryStore()
	m.now = func() time.Time { return now }
	return m
}

func get(t *testing.T, m RecoveryStore, tenant, id string) (StoredRecovery, bool) {
	t.Helper()
	got, err := m.GetMany(context.Background(), tenant, false, []RecoveryKey{{TenantID: tenant, CorrelationID: id}}, ReconVersion)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := got[RecoveryKey{TenantID: tenant, CorrelationID: id}]
	return r, ok
}

func TestRecoveryStoreMarkPendingLifecycle(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := recStore(now)
	w1 := now.Add(-3 * time.Hour)
	p := PendingRecovery{TenantID: "Acme ", CorrelationID: recA, CaseVersion: 2, CaseWritten: w1, CaseState: "CLOSED", WindowEnd: w1.Add(-time.Minute)}
	if n, err := m.MarkPending(ctx, []PendingRecovery{p}, ReconVersion); err != nil || n != 1 {
		t.Fatalf("insert: %d %v", n, err)
	}
	r, ok := get(t, m, "acme", recA)
	if !ok || r.Outcome != OutcomePending || r.CaseState != "closed" || !r.CaseWritten.Equal(w1) || r.Facts() != nil {
		t.Fatalf("pending row %+v", r)
	}
	// The same persist again changes nothing; an older one neither.
	for _, w := range []time.Time{w1, w1.Add(-time.Hour)} {
		p.CaseWritten = w
		if n, _ := m.MarkPending(ctx, []PendingRecovery{p}, ReconVersion); n != 0 {
			t.Fatalf("persist %v re-marked the case", w)
		}
	}
	// A reconciled answer for w1.
	r.Outcome, r.ReconciledAt = OutcomeReconciled, now
	r.FirstObserved, r.RecoveredAt, r.ServiceVerified, r.ComponentState = w1.Add(-10*time.Minute), w1.Add(-2*time.Minute), true, "explicitly_confirmed"
	r.ComponentRecoveredAt = w1.Add(-3 * time.Minute)
	if ok, err := m.Save(ctx, r); err != nil || !ok {
		t.Fatalf("save: %v %v", ok, err)
	}
	got, _ := get(t, m, "acme", recA)
	f := got.Facts()
	if f == nil || !f.ServiceVerified || !f.ComponentConfirmed || !f.RecoveredAt.Equal(r.RecoveredAt) || !got.Current(w1) {
		t.Fatalf("facts %+v", f)
	}
	// A newer persist resets it to pending, and the old answer is discarded.
	w2 := w1.Add(time.Hour)
	p.CaseWritten = w2
	if n, _ := m.MarkPending(ctx, []PendingRecovery{p}, ReconVersion); n != 1 {
		t.Fatal("a newer persist must re-mark the case")
	}
	got, _ = get(t, m, "acme", recA)
	if got.Outcome != OutcomePending || got.Facts() != nil || got.Current(w1) || !got.RecoveredAt.IsZero() {
		t.Fatalf("stale answer survived a re-persist: %+v", got)
	}
	// A save computed for the old persist is refused.
	if ok, _ := m.Save(ctx, r); ok {
		t.Fatal("a save for an older persist overwrote the new pending row")
	}
}

func TestRecoveryStoreMergedIsStoredAsMerged(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := recStore(now)
	for _, st := range []string{"merged", "superseded"} {
		id := recB
		if st == "superseded" {
			id = recC
		}
		if _, err := m.MarkPending(context.Background(), []PendingRecovery{{TenantID: "t", CorrelationID: id, CaseWritten: now, CaseState: st, WindowEnd: now}}, ReconVersion); err != nil {
			t.Fatal(err)
		}
		r, _ := get(t, m, "t", id)
		if r.Outcome != OutcomeMerged || r.ReconciledAt.IsZero() || r.Facts() != nil {
			t.Fatalf("%s: %+v", st, r)
		}
	}
	if due, _ := m.DuePending(context.Background(), now.Add(time.Hour), now, ReconVersion, 10); len(due) != 0 {
		t.Fatalf("a merged case entered the worklist: %+v", due)
	}
}

func TestRecoveryStoreRejectsInvalidRows(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := recStore(now)
	ctx := context.Background()
	if _, err := m.MarkPending(ctx, []PendingRecovery{{TenantID: "t", CorrelationID: "not-a-uuid", CaseWritten: now}}, ReconVersion); err == nil {
		t.Fatal("a malformed correlation id was stored")
	}
	if _, err := m.MarkPending(ctx, []PendingRecovery{{TenantID: "t", CorrelationID: recA}}, ReconVersion); err == nil {
		t.Fatal("a row with no case_written was stored")
	}
	if _, err := m.MarkPending(ctx, []PendingRecovery{{TenantID: "t", CorrelationID: recA, CaseWritten: now, CaseState: "closed", WindowEnd: now}}, ReconVersion); err != nil {
		t.Fatal(err)
	}
	base, _ := get(t, m, "t", recA)
	for name, mut := range map[string]func(*StoredRecovery){
		"reconciled with an unread later read": func(r *StoredRecovery) { r.Outcome, r.LaterUnread = OutcomeReconciled, true },
		"expired without a reason":             func(r *StoredRecovery) { r.Outcome = OutcomeEvidenceExpired },
		"reason without expiry":                func(r *StoredRecovery) { r.ExpiredReason = ExpiredArchiveGone },
		"unknown outcome":                      func(r *StoredRecovery) { r.Outcome = "recovered" },
		"unknown expiry reason":                func(r *StoredRecovery) { r.Outcome, r.ExpiredReason = OutcomeEvidenceExpired, "ttl" },
	} {
		r := base
		mut(&r)
		if ok, err := m.Save(ctx, r); err == nil || ok {
			t.Errorf("%s: saved (%v %v)", name, ok, err)
		}
	}
	r := base
	r.Outcome, r.ExpiredReason, r.ReconciledAt = OutcomeEvidenceExpired, ExpiredLaterHorizonPassed, now
	if ok, err := m.Save(ctx, r); err != nil || !ok {
		t.Fatalf("a valid expiry was refused: %v %v", ok, err)
	}
}

func TestRecoveryStoreIsTenantScoped(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := recStore(now)
	ctx := context.Background()
	// The same case id under two tenants: two separate rows.
	for _, tn := range []string{"a", "b"} {
		if _, err := m.MarkPending(ctx, []PendingRecovery{{TenantID: tn, CorrelationID: recA, CaseWritten: now, CaseState: "closed", WindowEnd: now}}, ReconVersion); err != nil {
			t.Fatal(err)
		}
	}
	rb, _ := get(t, m, "b", recA)
	rb.Outcome, rb.ReconciledAt, rb.ServiceVerified, rb.RecoveredAt, rb.FirstObserved = OutcomeReconciled, now, true, now, now.Add(-time.Minute)
	if ok, _ := m.Save(ctx, rb); !ok {
		t.Fatal("save b")
	}
	// A asks for B's key: default-closed.
	got, _ := m.GetMany(ctx, "a", false, []RecoveryKey{{TenantID: "b", CorrelationID: recA}}, ReconVersion)
	if len(got) != 0 {
		t.Fatalf("TENANT LEAK: a read b's recovery: %+v", got)
	}
	ra, _ := get(t, m, "a", recA)
	if ra.Outcome != OutcomePending || ra.ServiceVerified {
		t.Fatalf("b's save changed a's row: %+v", ra)
	}
	// Cross (the platform worker) sees both, each under its own key.
	got, _ = m.GetMany(ctx, "", true, []RecoveryKey{{TenantID: "a", CorrelationID: recA}, {TenantID: "B", CorrelationID: recA}}, ReconVersion)
	if len(got) != 2 || got[RecoveryKey{TenantID: "b", CorrelationID: recA}].Outcome != OutcomeReconciled {
		t.Fatalf("cross read %+v", got)
	}
	// A save names its own tenant: writing "a"'s row with b's answer needs a's
	// case_written, which is a's own row; the stored tenant is the row's.
	rb.TenantID = "c"
	if ok, _ := m.Save(ctx, rb); ok {
		t.Fatal("a save landed on a tenant with no such row")
	}
}

func TestRecoveryStoreWorklist(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := recStore(now)
	ctx := context.Background()
	finalBefore := now.Add(-25 * time.Hour)
	ids := []string{
		"00000000-0000-4000-8000-000000000001", "00000000-0000-4000-8000-000000000002",
		"00000000-0000-4000-8000-000000000003", "00000000-0000-4000-8000-000000000004",
		"00000000-0000-4000-8000-000000000005",
	}
	rows := []PendingRecovery{
		{TenantID: "a", CorrelationID: ids[0], CaseWritten: now, CaseState: "closed", WindowEnd: now.Add(-48 * time.Hour)}, // due, oldest
		{TenantID: "b", CorrelationID: ids[1], CaseWritten: now, CaseState: "closed", WindowEnd: now.Add(-30 * time.Hour)}, // due
		{TenantID: "a", CorrelationID: ids[2], CaseWritten: now, CaseState: "closed", WindowEnd: now.Add(-2 * time.Hour)},  // not final
		{TenantID: "a", CorrelationID: ids[3], CaseWritten: now, CaseState: "open", WindowEnd: now.Add(-72 * time.Hour)},   // open
		{TenantID: "a", CorrelationID: ids[4], CaseWritten: now, CaseState: "closed"},                                      // no window end
	}
	if _, err := m.MarkPending(ctx, rows, ReconVersion); err != nil {
		t.Fatal(err)
	}
	due, err := m.DuePending(ctx, finalBefore, now, ReconVersion, 10)
	if err != nil || len(due) != 2 || due[0].CorrelationID != ids[0] || due[1].CorrelationID != ids[1] {
		t.Fatalf("due %+v %v", due, err)
	}
	if lim, _ := m.DuePending(ctx, finalBefore, now, ReconVersion, 1); len(lim) != 1 || lim[0].CorrelationID != ids[0] {
		t.Fatalf("limit %+v", lim)
	}
	// A retry pushed into the future leaves the worklist until it is due.
	r := due[0]
	r.Attempts, r.NextAttemptAt, r.LastError = 1, now.Add(30*time.Minute), "clickhouse unavailable"
	if ok, _ := m.Save(ctx, r); !ok {
		t.Fatal("retry save")
	}
	if d, _ := m.DuePending(ctx, finalBefore, now, ReconVersion, 10); len(d) != 1 || d[0].CorrelationID != ids[1] {
		t.Fatalf("a deferred retry stayed due: %+v", d)
	}
	if d, _ := m.DuePending(ctx, finalBefore, now.Add(31*time.Minute), ReconVersion, 10); len(d) != 2 {
		t.Fatalf("a retry did not come back when due: %+v", d)
	}
	st, _ := m.PendingStats(ctx, finalBefore, ReconVersion)
	if st.Pending != 5 || !st.OldestFinalWindowEnd.Equal(now.Add(-48*time.Hour)) {
		t.Fatalf("stats %+v", st)
	}
	// Another recon version sees none of it.
	if d, _ := m.DuePending(ctx, finalBefore, now, "rr-0", 10); len(d) != 0 {
		t.Fatal("recon versions mixed")
	}
}

func TestRecoveryStoreIsBounded(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	m := recStore(now)
	m.rowCap = 3
	var rows []PendingRecovery
	for i := 0; i < 3+memCompactSlack+1; i++ {
		id := []byte("00000000-0000-4000-8000-000000000000")
		hex := "0123456789abcdef"
		for k, n := 0, i; k < 6; k++ {
			id[35-k] = hex[n%16]
			n /= 16
		}
		rows = append(rows, PendingRecovery{TenantID: "t", CorrelationID: string(id), CaseWritten: now.Add(time.Duration(i) * time.Second), CaseState: "closed", WindowEnd: now})
	}
	if _, err := m.MarkPending(context.Background(), rows, ReconVersion); err != nil {
		t.Fatal(err)
	}
	if len(m.by) != 3 {
		t.Fatalf("resident %d, want the cap 3", len(m.by))
	}
	last := rows[len(rows)-1]
	if _, ok := get(t, m, "t", last.CorrelationID); !ok {
		t.Fatal("compaction dropped the newest case instead of the oldest")
	}
}

// TestStoredRecoveryFactsComponentNeedsConfirmation: only an explicitly
// confirmed component recovery bounds the component outage; a partial or
// failed-validation one is stored but never feeds component_recovered.
func TestStoredRecoveryFactsComponentNeedsConfirmation(t *testing.T) {
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for state, want := range map[string]bool{
		"explicitly_confirmed": true, "partial": false, "failed_validation": false, "not_observed": false, "": false,
	} {
		r := StoredRecovery{Outcome: OutcomeReconciled, ComponentState: state, ComponentRecoveredAt: now, FirstObserved: now.Add(-time.Minute)}
		if got := r.Facts().ComponentConfirmed; got != want {
			t.Errorf("%q: ComponentConfirmed = %v, want %v", state, got, want)
		}
		lc := DeriveLifecycle(CorrTimeFacts{WindowStart: now.Add(-time.Minute), State: "closed", Recovery: r.Facts()}, ITSMTimeFacts{})
		if _, ok := lc[EvComponentRecovered]; ok != want {
			t.Errorf("%q: component_recovered stamped = %v, want %v", state, ok, want)
		}
	}
}
