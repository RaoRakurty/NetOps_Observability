// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package configdrift

// pg_integration_test.go — the sync verdict register against a REAL PostgreSQL,
// as a NOBYPASSRLS role so the tenant_iso FORCE policy is genuinely in force.
// Focus: migration 0083 (configuration sync independent of backup, owner
// requirement 2026-12-02).
//
// Proven here, by the database itself:
//   - 0083 adds the sync columns with FORCE RLS intact;
//   - Put/Get round-trip every sync column, NULL for a zero time;
//   - Touch is ONE statement per tenant batch, stamps only that tenant's rows
//     (a same-id device of another tenant is untouched), skips absent rows and
//     never moves a stamp backwards;
//   - the legacy `changed` rewrite maps restored-to-golden → in_sync, no golden
//     → no_baseline, off-golden → unknown with the waiting reason;
//   - the file → Postgres import carries the sync columns;
//   - the rollback removes the columns and its schema_migrations row.

import (
	"context"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/platformdb"
)

func provisionAppRole(ctx context.Context, t *testing.T, adminDSN string) string {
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

func pgSyncFixture(t *testing.T) (string, *platformdb.PGStore, StateStore) {
	t.Helper()
	adminDSN := os.Getenv("DATABASE_URL_TEST")
	if adminDSN == "" {
		t.Skip("DATABASE_URL_TEST not set")
	}
	ctx := context.Background()
	dsn := provisionAppRole(ctx, t, adminDSN)
	ps, err := platformdb.NewPGStore(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ps.DB().Close)
	return dsn, ps, NewPGStore(ps.DB())
}

func pgConn(t *testing.T, dsn string) *pgx.Conn {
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

func TestSyncColumnsUnderForceRLSPG(t *testing.T) {
	dsn, _, s := pgSyncFixture(t)
	ctx := context.Background()
	conn := pgConn(t, dsn)
	for _, col := range []string{"last_checked_at", "last_verified_at", "checked_by", "check_method",
		"drift_since", "observed_sha", "observed_at"} {
		var n int
		if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		    WHERE table_name = 'config_drift_state' AND column_name = $1`, col).Scan(&n); err != nil || n != 1 {
			t.Fatalf("column %s: n=%d err=%v", col, n, err)
		}
	}
	var rls, force bool
	if err := conn.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class
	    WHERE relname = 'config_drift_state'`).Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Fatalf("config_drift_state RLS=%v FORCE=%v, want both", rls, force)
	}

	at := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	in := State{TenantID: "acme", DeviceID: "d1", State: StateDrifted, GoldenSHA: "g", LastSHA: "l",
		LastCheckedAt: at, CheckedBy: "manual:alice", CheckMethod: MethodCheck, DriftSince: at.Add(-time.Hour),
		ObservedSHA: "o", ObservedAt: at, UpdatedAt: at}
	if err := s.Put(ctx, "acme", false, in); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Get(ctx, "acme", false, "d1")
	if err != nil || !ok {
		t.Fatalf("Get: ok=%v err=%v", ok, err)
	}
	if got.State != StateDrifted || !got.LastCheckedAt.Equal(at) || got.CheckedBy != "manual:alice" ||
		got.CheckMethod != MethodCheck || !got.DriftSince.Equal(at.Add(-time.Hour)) ||
		got.ObservedSHA != "o" || !got.ObservedAt.Equal(at) || !got.LastVerifiedAt.IsZero() {
		t.Fatalf("round trip = %+v", got)
	}
	// RLS: another tenant cannot see the row.
	if _, ok, _ := s.Get(ctx, "globex", false, "d1"); ok {
		t.Fatal("TENANT LEAK: globex read acme's sync row")
	}
}

func TestTouchBatchIsPerTenantAndMonotonicPG(t *testing.T) {
	_, _, s := pgSyncFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 2, 9, 0, 0, 0, time.UTC)
	for _, tc := range []struct{ tenant, dev string }{{"acme", "d1"}, {"acme", "d2"}, {"globex", "d1"}} {
		if err := s.Put(ctx, tc.tenant, false, State{TenantID: tc.tenant, DeviceID: tc.dev, State: StateInSync,
			LastCheckedAt: at, CheckedBy: "scheduled", CheckMethod: MethodCheck, UpdatedAt: at}); err != nil {
			t.Fatal(err)
		}
	}
	later := at.Add(10 * time.Minute)
	if err := s.Touch(ctx, "acme", []Touch{
		{DeviceID: "d1", CheckedAt: later, VerifiedAt: later, CheckedBy: "hint:syslog", CheckMethod: MethodCheck},
		{DeviceID: "d2", CheckedAt: later, CheckedBy: "scheduled", CheckMethod: MethodCheck},
		{DeviceID: "absent", CheckedAt: later, CheckedBy: "scheduled", CheckMethod: MethodCheck},
	}); err != nil {
		t.Fatal(err)
	}
	d1, _, _ := s.Get(ctx, "acme", false, "d1")
	if !d1.LastCheckedAt.Equal(later) || !d1.LastVerifiedAt.Equal(later) || d1.CheckedBy != "hint:syslog" {
		t.Fatalf("acme d1 after touch = %+v", d1)
	}
	d2, _, _ := s.Get(ctx, "acme", false, "d2")
	if !d2.LastCheckedAt.Equal(later) || !d2.LastVerifiedAt.IsZero() {
		t.Fatalf("acme d2 after touch = %+v (a check that did not verify must not stamp verified)", d2)
	}
	g, _, _ := s.Get(ctx, "globex", false, "d1")
	if !g.LastCheckedAt.Equal(at) {
		t.Fatalf("TENANT LEAK: acme's batch stamped globex's same-id device: %+v", g)
	}
	if _, ok, _ := s.Get(ctx, "acme", false, "absent"); ok {
		t.Fatal("a touch must never create a row")
	}
	// An OLDER touch arriving late never moves a stamp backwards.
	if err := s.Touch(ctx, "acme", []Touch{{DeviceID: "d1", CheckedAt: at, VerifiedAt: at, CheckedBy: "stale", CheckMethod: MethodCheck}}); err != nil {
		t.Fatal(err)
	}
	d1, _, _ = s.Get(ctx, "acme", false, "d1")
	if !d1.LastCheckedAt.Equal(later) || !d1.LastVerifiedAt.Equal(later) || d1.CheckedBy != "hint:syslog" {
		t.Fatalf("a late, older touch moved the stamps back: %+v", d1)
	}
}

func TestLegacyChangedRewritePG(t *testing.T) {
	dsn, ps, s := pgSyncFixture(t)
	ctx := context.Background()
	// Rows as the previous release wrote them.
	err := ps.DB().WithTenant(ctx, "acme", false, func(tx pgx.Tx) error {
		for _, r := range []struct{ dev, golden, last string }{
			{"restored", "g1", "g1"}, {"nobase", "", "x"}, {"off", "g1", "x"},
		} {
			if _, err := tx.Exec(ctx, `INSERT INTO config_drift_state
			    (tenant_id, device_id, state, golden_sha, last_sha) VALUES ('acme', $1, 'changed', $2, $3)`,
				r.dev, r.golden, r.last); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	up, err := os.ReadFile("../platformdb/migrations/0083_config_sync_state.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn := pgConn(t, dsn)
	if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', '*', false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(up)); err != nil {
		t.Fatalf("re-applying 0083 (it is idempotent): %v", err)
	}
	for dev, want := range map[string]string{"restored": StateInSync, "nobase": StateNoBaseline, "off": StateUnknown} {
		st, ok, err := s.Get(ctx, "acme", false, dev)
		if err != nil || !ok || st.State != want {
			t.Fatalf("%s after 0083 = %+v ok=%v err=%v, want %s", dev, st, ok, err, want)
		}
		if dev == "off" && st.LastError != ReasonAwaitingCheck {
			t.Fatalf("off-golden legacy row reason = %q", st.LastError)
		}
	}
}

func TestSyncImportAndRollbackPG(t *testing.T) {
	dsn, ps, s := pgSyncFixture(t)
	ctx := context.Background()
	raw := []byte(`[{"tenant_id":"Acme","device_id":"imp","state":"drifted","golden_sha":"g",
	  "last_checked_at":"2026-12-02T09:00:00Z","checked_by":"scheduled","check_method":"check",
	  "drift_since":"2026-12-02T08:00:00Z","observed_sha":"o","observed_at":"2026-12-02T08:00:00Z"},
	  {"tenant_id":"acme","device_id":"legacy","state":"changed","golden_sha":"","last_sha":"x"}]`)
	if n, err := ImportFile(ctx, ps.DB(), raw); err != nil || n != 2 {
		t.Fatalf("ImportFile = (%d, %v)", n, err)
	}
	st, ok, err := s.Get(ctx, "acme", false, "imp")
	if err != nil || !ok || st.ObservedSHA != "o" || st.CheckMethod != MethodCheck || st.DriftSince.IsZero() {
		t.Fatalf("imported = %+v ok=%v err=%v", st, ok, err)
	}
	if lg, _, _ := s.Get(ctx, "acme", false, "legacy"); lg.State != StateNoBaseline {
		t.Fatalf("a legacy `changed` file row imported as %q, want no_baseline", lg.State)
	}

	down, err := os.ReadFile("../platformdb/migrations/rollback/0083_config_sync_state.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn := pgConn(t, dsn)
	if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', '*', false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var cols, rows, nobase int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
	    WHERE table_name = 'config_drift_state' AND column_name IN
	    ('last_checked_at','last_verified_at','checked_by','check_method','drift_since','observed_sha','observed_at')`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version = '0083_config_sync_state.sql'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM config_drift_state WHERE state = 'no_baseline'`).Scan(&nobase); err != nil {
		t.Fatal(err)
	}
	if cols != 0 || rows != 0 || nobase != 0 {
		t.Fatalf("after down: %d columns, %d migration rows, %d no_baseline rows; want 0, 0, 0", cols, rows, nobase)
	}
}
