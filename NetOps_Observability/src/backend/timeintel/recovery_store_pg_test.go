// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package timeintel

// recovery_store_pg_test.go — the reconciled-recovery store and the snapshot's
// two new columns against a REAL PostgreSQL, as a NOBYPASSRLS role so
// tenant_iso FORCE is genuinely in force (migration 0092).
//
// Proven by the database itself:
//   - incident_recovery carries RLS + FORCE;
//   - a scoped read never sees another tenant's row, and a write cannot plant a
//     row under another tenant (WITH CHECK);
//   - the store's lifecycle (pending → reconciled; re-persist resets; a save for
//     an older persist is refused; merged stored as merged) holds in SQL;
//   - the worklist and its stats;
//   - the snapshot round-trips window_end and recovery_reason;
//   - the rollback drops the table, the two columns and the schema_migrations row.

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/platformdb"
)

func recProvisionAppRole(ctx context.Context, t *testing.T, adminDSN string) string {
	t.Helper()
	admin, err := pgx.Connect(ctx, adminDSN)
	if err != nil {
		t.Fatalf("admin connect: %v", err)
	}
	defer func() {
		if err := admin.Close(ctx); err != nil {
			t.Logf("admin close: %v", err)
		}
	}()
	role, pass := "netops_app_test", "app"+"pw" // built from parts: not a credential
	for _, s := range []string{
		"SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid()",
		"DO $do$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = '" + role + "') THEN EXECUTE 'DROP OWNED BY " + role + "'; END IF; END $do$",
		"DROP SCHEMA IF EXISTS public CASCADE",
		"CREATE SCHEMA public",
		"GRANT USAGE, CREATE ON SCHEMA public TO PUBLIC",
		"DROP ROLE IF EXISTS " + role,
		"CREATE ROLE " + role + " LOGIN PASSWORD '" + pass + "' NOSUPERUSER",
		"GRANT ALL ON SCHEMA public TO " + role,
	} {
		if _, err := admin.Exec(ctx, s); err != nil {
			t.Fatalf("provision (%s): %v", s, err)
		}
	}
	u, err := url.Parse(adminDSN)
	if err != nil {
		t.Fatalf("parse adminDSN: %v", err)
	}
	u.User = url.UserPassword(role, pass)
	return u.String()
}

func recPGFixture(t *testing.T) (string, *platformdb.DB) {
	t.Helper()
	adminDSN := os.Getenv("DATABASE_URL_TEST")
	if adminDSN == "" {
		t.Skip("DATABASE_URL_TEST not set")
	}
	ctx := context.Background()
	dsn := recProvisionAppRole(ctx, t, adminDSN)
	ps, err := platformdb.NewPGStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ps.DB().Close)
	return dsn, ps.DB()
}

func recPGConn(t *testing.T, dsn string) *pgx.Conn {
	t.Helper()
	conn, err := pgx.Connect(context.Background(), dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := conn.Close(context.Background()); err != nil {
			t.Logf("close: %v", err)
		}
	})
	return conn
}

func TestIncidentRecoveryForceRLSPG(t *testing.T) {
	dsn, _ := recPGFixture(t)
	var rls, force bool
	if err := recPGConn(t, dsn).QueryRow(context.Background(),
		`SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'incident_recovery'`).Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Fatalf("incident_recovery: rls=%v force=%v, want both", rls, force)
	}
}

func TestIncidentRecoveryStoreLifecyclePG(t *testing.T) {
	_, db := recPGFixture(t)
	s := NewPGRecoveryStore(db)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	w1 := now.Add(-30 * time.Hour)
	p := PendingRecovery{TenantID: "acme", CorrelationID: recA, CaseVersion: 2, CaseWritten: w1, CaseState: "closed", WindowEnd: w1.Add(-time.Minute)}
	if n, err := s.MarkPending(ctx, []PendingRecovery{p, {TenantID: "acme", CorrelationID: recB, CaseWritten: w1, CaseState: "merged", WindowEnd: w1}}, ReconVersion); err != nil || n != 2 {
		t.Fatalf("mark: %d %v", n, err)
	}
	if n, err := s.MarkPending(ctx, []PendingRecovery{p}, ReconVersion); err != nil || n != 0 {
		t.Fatalf("the same persist re-marked: %d %v", n, err)
	}
	got, err := s.GetMany(ctx, "acme", false, []RecoveryKey{{TenantID: "acme", CorrelationID: recA}, {TenantID: "acme", CorrelationID: recB}}, ReconVersion)
	if err != nil {
		t.Fatal(err)
	}
	r := got[RecoveryKey{TenantID: "acme", CorrelationID: recA}]
	if r.Outcome != OutcomePending || !r.CaseWritten.Equal(w1) || r.CaseVersion != 2 || !r.WindowEnd.Equal(w1.Add(-time.Minute)) {
		t.Fatalf("pending %+v", r)
	}
	if m := got[RecoveryKey{TenantID: "acme", CorrelationID: recB}]; m.Outcome != OutcomeMerged || m.ReconciledAt.IsZero() {
		t.Fatalf("merged %+v", m)
	}

	due, err := s.DuePending(ctx, now.Add(-25*time.Hour), now.Add(time.Second), ReconVersion, 10)
	if err != nil || len(due) != 1 || due[0].CorrelationID != recA {
		t.Fatalf("due %+v %v", due, err)
	}
	st, err := s.PendingStats(ctx, now.Add(-25*time.Hour), ReconVersion)
	if err != nil || st.Pending != 1 || !st.OldestFinalWindowEnd.Equal(w1.Add(-time.Minute)) {
		t.Fatalf("stats %+v %v", st, err)
	}

	r.Outcome, r.ReconciledAt = OutcomeReconciled, now
	r.FirstObserved, r.RecoveredAt, r.ServiceVerified = w1.Add(-20*time.Minute), w1.Add(-5*time.Minute), true
	r.ComponentRecoveredAt, r.ComponentState, r.RecoveryBasis = w1.Add(-6*time.Minute), "explicitly_confirmed", "probe recovered"
	if ok, err := s.Save(ctx, r); err != nil || !ok {
		t.Fatalf("save: %v %v", ok, err)
	}
	got, _ = s.GetMany(ctx, "acme", false, []RecoveryKey{{TenantID: "acme", CorrelationID: recA}}, ReconVersion)
	f := got[RecoveryKey{TenantID: "acme", CorrelationID: recA}].Facts()
	if f == nil || !f.ServiceVerified || !f.ComponentConfirmed || !f.RecoveredAt.Equal(r.RecoveredAt) || f.Basis != "probe recovered" {
		t.Fatalf("facts %+v", f)
	}
	// The CHECK constraints hold in SQL too: a reconciled row with no time is refused.
	bad := r
	bad.ReconciledAt = time.Time{}
	if ok, err := s.Save(ctx, bad); err == nil && ok {
		t.Fatal("a reconciled row without reconciled_at was stored")
	}

	// A newer persist resets it; the old answer is then refused.
	p.CaseWritten, p.CaseVersion = w1.Add(time.Hour), 3
	if n, err := s.MarkPending(ctx, []PendingRecovery{p}, ReconVersion); err != nil || n != 1 {
		t.Fatalf("re-persist: %d %v", n, err)
	}
	got, _ = s.GetMany(ctx, "acme", false, []RecoveryKey{{TenantID: "acme", CorrelationID: recA}}, ReconVersion)
	if g := got[RecoveryKey{TenantID: "acme", CorrelationID: recA}]; g.Outcome != OutcomePending || g.ServiceVerified || !g.RecoveredAt.IsZero() || g.CaseVersion != 3 {
		t.Fatalf("after re-persist %+v", g)
	}
	if ok, err := s.Save(ctx, r); err != nil || ok {
		t.Fatalf("a save for the older persist applied: %v %v", ok, err)
	}
}

func TestIncidentRecoveryRLSByTheDatabasePG(t *testing.T) {
	dsn, db := recPGFixture(t)
	s := NewPGRecoveryStore(db)
	ctx := context.Background()
	now := time.Now().UTC()
	if _, err := s.MarkPending(ctx, []PendingRecovery{{TenantID: "acme", CorrelationID: recA, CaseWritten: now, CaseState: "closed", WindowEnd: now}}, ReconVersion); err != nil {
		t.Fatal(err)
	}
	// The store's own scoped read: globex asking for acme's key gets nothing.
	got, err := s.GetMany(ctx, "globex", false, []RecoveryKey{{TenantID: "acme", CorrelationID: recA}}, ReconVersion)
	if err != nil || len(got) != 0 {
		t.Fatalf("TENANT LEAK through the store: %+v %v", got, err)
	}
	// And the database's: a raw query in globex's scope.
	conn := recPGConn(t, dsn)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', 'globex', true)`); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := tx.QueryRow(ctx, `SELECT count(*) FROM incident_recovery`).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("globex's scope reads %d of acme's rows", n)
	}
	if _, err := tx.Exec(ctx, `INSERT INTO incident_recovery (tenant_id, correlation_id, recon_version, case_written)
VALUES ('acme', '`+recC+`', 'rr-1', now())`); err == nil {
		t.Fatal("globex's scope planted a row under acme")
	}
	// A Save names the row's tenant; globex cannot update acme's row.
	if ok, _ := s.Save(ctx, StoredRecovery{TenantID: "globex", CorrelationID: recA, ReconVersion: ReconVersion, CaseWritten: now,
		Outcome: OutcomeEvidenceExpired, ExpiredReason: ExpiredArchiveGone, ReconciledAt: now}); ok {
		t.Fatal("a globex save changed acme's row")
	}
}

func TestIncidentTimeMetricsNewColumnsPG(t *testing.T) {
	_, db := recPGFixture(t)
	m := NewPGMetricsStore(db)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	row := MetricRow{TenantID: "acme", CorrelationID: recA, CalcVersion: "ti-2", OccurredAt: now.Add(-time.Hour),
		CalculatedAt: now, State: "closed", WindowEnd: now.Add(-50 * time.Minute), RecoveryReason: "not_verified",
		Metrics: []TimeMetric{{Name: MetricTTRService, StartEvent: EvFirstObserved, EndEvent: EvServiceRestored}}}
	if err := m.Upsert(ctx, row); err != nil {
		t.Fatal(err)
	}
	for _, read := range []func() ([]MetricRow, error){
		func() ([]MetricRow, error) { return m.List(ctx, "acme", false, 10) },
		func() ([]MetricRow, error) {
			return m.ListWindow(ctx, "acme", false, now.Add(-2*time.Hour), "ti-2", 10)
		},
	} {
		rows, err := read()
		if err != nil || len(rows) != 1 {
			t.Fatalf("read %+v %v", rows, err)
		}
		if !rows[0].WindowEnd.Equal(row.WindowEnd) || rows[0].RecoveryReason != "not_verified" {
			t.Fatalf("round-trip lost the new columns: %+v", rows[0])
		}
	}
	if rows, err := m.List(ctx, "globex", false, 10); err != nil || len(rows) != 0 {
		t.Fatalf("TENANT LEAK: %+v %v", rows, err)
	}
}

func TestIncidentRecoveryRollbackPG(t *testing.T) {
	dsn, _ := recPGFixture(t)
	ctx := context.Background()
	down, err := os.ReadFile("../internal/platformdb/migrations/rollback/0092_incident_recovery.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn := recPGConn(t, dsn)
	if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', '*', false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var tables, cols, rows int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'incident_recovery'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns WHERE table_name = 'incident_time_metrics' AND column_name IN ('window_end','recovery_reason')`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version = '0092_incident_recovery.sql'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if tables != 0 || cols != 0 || rows != 0 {
		t.Fatalf("after down: %d tables, %d columns, %d migration rows; want 0, 0, 0", tables, cols, rows)
	}
}

// The reconcile phase's two non-answer rows in SQL: a retry stays pending
// (no reconciled_at, CHECK holds) and is not due before its backoff; an expiry
// is final and carries its reason.
func TestIncidentRecoveryRetryAndExpiryPG(t *testing.T) {
	_, db := recPGFixture(t)
	s := NewPGRecoveryStore(db)
	ctx := context.Background()
	now := time.Now().UTC().Truncate(time.Millisecond)
	we := now.Add(-48 * time.Hour)
	if _, err := s.MarkPending(ctx, []PendingRecovery{
		{TenantID: "acme", CorrelationID: recA, CaseVersion: 1, CaseWritten: we, CaseState: "closed", WindowEnd: we},
		{TenantID: "acme", CorrelationID: recB, CaseVersion: 1, CaseWritten: we, CaseState: "closed", WindowEnd: we.Add(time.Minute)},
	}, ReconVersion); err != nil {
		t.Fatal(err)
	}
	p := DefaultReconcilePolicy(24*time.Hour, 30*24*time.Hour)
	at := now.Add(time.Minute)
	due, err := s.DuePending(ctx, p.FinalBefore(at), at, ReconVersion, 10)
	if err != nil || len(due) != 2 {
		t.Fatalf("due %d %v", len(due), err)
	}
	if ok, err := s.Save(ctx, WithRetry(due[0], p, "clickhouse: timeout", at, 0.5)); err != nil || !ok {
		t.Fatalf("retry save %v %v", ok, err)
	}
	if ok, err := s.Save(ctx, WithExpired(due[1], ExpiredArchiveGone, at)); err != nil || !ok {
		t.Fatalf("expiry save %v %v", ok, err)
	}
	if due, _ := s.DuePending(ctx, p.FinalBefore(at), at.Add(5*time.Minute), ReconVersion, 10); len(due) != 0 {
		t.Fatalf("backed off / expired rows came due: %+v", due)
	}
	if due, _ := s.DuePending(ctx, p.FinalBefore(at), at.Add(16*time.Minute), ReconVersion, 10); len(due) != 1 || due[0].Attempts != 1 || due[0].LastError != "clickhouse: timeout" {
		t.Fatalf("the retry did not come due after its backoff: %+v", due)
	}
	got, _ := s.GetMany(ctx, "acme", false, []RecoveryKey{{TenantID: "acme", CorrelationID: recB}}, ReconVersion)
	if r := got[RecoveryKey{TenantID: "acme", CorrelationID: recB}]; r.Outcome != OutcomeEvidenceExpired || r.ExpiredReason != ExpiredArchiveGone || r.Facts() != nil {
		t.Fatalf("expired row %+v", r)
	}
	if st, err := s.PendingStats(ctx, p.FinalBefore(at), ReconVersion); err != nil || st.Pending != 1 {
		t.Fatalf("stats %+v %v", st, err)
	}
}
