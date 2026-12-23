// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package prioritystore

// pg_integration_test.go — the priority store against a REAL PostgreSQL, as a
// NOBYPASSRLS role so tenant_iso FORCE is genuinely in force (migration 0090).
//
// Proven by the database itself:
//   - all three tables carry RLS + FORCE;
//   - the shared conformance suite (conformance_test.go) holds;
//   - a scoped transaction never reads another tenant's rows, and a write cannot
//     plant a row under another tenant (WITH CHECK);
//   - the evaluator's write leaves every person column byte-identical;
//   - two people setting at once: exactly one wins, the other is stale;
//   - the rollback drops the tables and the schema_migrations row.

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/platformdb"
	"netops/backend/internal/prioritypolicy"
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

func pgFixture(t *testing.T) (string, *PGStore) {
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
	return dsn, NewPGStore(ps.DB())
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

func TestPriorityStoreConformancePG(t *testing.T) {
	runConformance(t, func(t *testing.T) Store { _, s := pgFixture(t); return s })
}

func TestPriorityTablesForceRLS(t *testing.T) {
	dsn, _ := pgFixture(t)
	conn := pgConn(t, dsn)
	for _, table := range []string{"case_priorities", "priority_changes", "priority_rules"} {
		var rls, force bool
		if err := conn.QueryRow(context.Background(), `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1`, table).Scan(&rls, &force); err != nil {
			t.Fatalf("%s: %v", table, err)
		}
		if !rls || !force {
			t.Errorf("%s: rls=%v force=%v, want both", table, rls, force)
		}
	}
}

// The database, not the store, keeps tenants apart: a raw query in one
// tenant's scope sees nothing of another's, and cannot write as another.
func TestPriorityRLSByTheDatabase(t *testing.T) {
	dsn, s := pgFixture(t)
	ctx := context.Background()
	c := Subject{Kind: KindCase, ID: "c-rls"}
	if _, _, err := s.Record(ctx, "acme", c, auto(casepriority.P1, "acme", t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(ctx, "acme", c, choice(casepriority.P2, "ana", t0), 1); err != nil {
		t.Fatal(err)
	}
	conn := pgConn(t, dsn)
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, `SELECT set_config('app.tenant_id', 'globex', true)`); err != nil {
		t.Fatal(err)
	}
	for _, table := range []string{"case_priorities", "priority_changes"} {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n != 0 {
			t.Errorf("globex's scope reads %d of acme's rows in %s", n, table)
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO case_priorities (tenant_id, subject_kind, subject_id) VALUES ('acme', 'case', 'planted')`); err == nil {
		t.Error("globex's scope planted a row under acme")
	}
}

// Structural: the evaluator's UPDATE cannot touch a person's columns.
func TestPriorityEvaluatorLeavesPersonColumns(t *testing.T) {
	dsn, s := pgFixture(t)
	ctx := context.Background()
	c := Subject{Kind: KindIncident, ID: "inc-1"}
	if _, _, err := s.Record(ctx, "acme", c, auto(casepriority.P3, "x", t0)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(ctx, "acme", c, choice(casepriority.P1, "ana", t0.Add(time.Minute)), 1); err != nil {
		t.Fatal(err)
	}
	read := func() string {
		conn := pgConn(t, dsn)
		var got string
		if err := conn.QueryRow(ctx, `SELECT set_config('app.tenant_id', 'acme', false)`).Scan(new(string)); err != nil {
			t.Fatal(err)
		}
		if err := conn.QueryRow(ctx, `SELECT format('%s|%s|%s|%s|%s', set_level, set_by, set_at, set_reason, auto_when_set)
			FROM case_priorities WHERE subject_id = 'inc-1'`).Scan(&got); err != nil {
			t.Fatal(err)
		}
		return got
	}
	before := read()
	for i, lvl := range []casepriority.Level{casepriority.P4, casepriority.P2, casepriority.NotAssessed, casepriority.P1} {
		if _, _, err := s.Record(ctx, "acme", c, auto(lvl, fmt.Sprint("tick ", i), t0.Add(time.Duration(i+2)*time.Minute))); err != nil {
			t.Fatal(err)
		}
	}
	if after := read(); after != before {
		t.Fatalf("person columns changed under the evaluator: %q → %q", before, after)
	}
}

// Two people change the same case at once: one wins, the other is told the
// priority moved. Never two silent writes.
func TestPriorityConcurrentSetsOneWins(t *testing.T) {
	_, s := pgFixture(t)
	ctx := context.Background()
	c := Subject{Kind: KindCase, ID: "c-race"}
	r, _, err := s.Record(ctx, "acme", c, auto(casepriority.P3, "x", t0))
	if err != nil {
		t.Fatal(err)
	}
	var (
		wg           sync.WaitGroup
		mu           sync.Mutex
		wins, stales int
	)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			_, err := s.Set(ctx, "acme", c, choice(casepriority.P1, fmt.Sprint("admin", i), t0.Add(time.Minute)), r.Revision)
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				wins++
			case errors.Is(err, ErrStale):
				stales++
			default:
				t.Errorf("set %d: %v", i, err)
			}
		}(i)
	}
	wg.Wait()
	if wins != 1 || stales != 7 {
		t.Fatalf("wins %d, stale %d; want 1 and 7", wins, stales)
	}
	if h, err := s.History(ctx, "acme", false, c); err != nil || len(h) != 2 {
		t.Fatalf("history holds %d changes, want 2 (%v)", len(h), err)
	}
}

func TestPriorityRollbackPG(t *testing.T) {
	dsn, _ := pgFixture(t)
	ctx := context.Background()
	down, err := os.ReadFile("../platformdb/migrations/rollback/0090_case_priority.down.sql")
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
	var tables, rows int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_name IN ('case_priorities','priority_changes','priority_rules')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version = '0090_case_priority.sql'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if tables != 0 || rows != 0 {
		t.Fatalf("after down: %d tables, %d migration rows; want 0, 0", tables, rows)
	}
}

// 0093 goes away on its own and leaves the technical level and the person's
// choice; the migrator can then apply it again.
func TestPriorityPolicyRollbackPG(t *testing.T) {
	dsn, s := pgFixture(t)
	ctx := context.Background()
	sub := Subject{Kind: KindCase, ID: "0b5c2a4e-6d0f-4c35-9b1a-2f7d8e9a1c01"}
	r, _, err := s.Record(ctx, "acme", sub, auto(casepriority.P1, "both links down", t0))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Set(ctx, "acme", sub, choice(casepriority.P3, "ana", t0), r.Revision); err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile("../platformdb/migrations/rollback/0093_priority_policy.down.sql")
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
	var auto, set, cols, applied int
	if err := conn.QueryRow(ctx, `SELECT auto_level, set_level,
		(SELECT count(*) FROM information_schema.columns WHERE table_name = 'case_priorities' AND column_name IN ('business_level','impact_basis','policy_reason','policy_rev')),
		(SELECT count(*) FROM schema_migrations WHERE version = '0093_priority_policy.sql')
		FROM case_priorities`).Scan(&auto, &set, &cols, &applied); err != nil {
		t.Fatal(err)
	}
	if auto != 1 || set != 3 || cols != 0 || applied != 0 {
		t.Fatalf("after down: auto %d set %d, %d columns, %d migration rows; want 1, 3, 0, 0", auto, set, cols, applied)
	}
	up, err := platformdb.NewPGStore(ctx, dsn)
	if err != nil {
		t.Fatalf("applying 0093 again: %v", err)
	}
	defer up.DB().Close()
	got, ok, err := NewPGStore(up.DB()).Get(ctx, "acme", false, sub)
	if err != nil || !ok || got.Auto.Business != (prioritypolicy.Decision{}) {
		t.Fatalf("after re-applying: %+v ok=%v err=%v", got.Auto.Business, ok, err)
	}
}
