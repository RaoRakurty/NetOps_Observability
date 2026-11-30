// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package outputshape

// pg_integration_test.go — storage-layer proof for migration 0081, against a real
// PostgreSQL as a NOBYPASSRLS role: FORCE-RLS confines every statement to the
// tenant (even an unfiltered one); a view round-trips; the one-view-per-command
// UNIQUE index and the per-tenant ceiling hold; another tenant's id is
// ErrNotFound on every verb; a cross-tenant insert is refused by WITH CHECK; the
// rollback removes the table and its schema_migrations row.

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"os"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"netops/backend/internal/platformdb"
)

// provisionAppRole mirrors the root package's helper (tests there are not
// importable): a clean schema and a non-superuser DSN.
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

func pgFixture(t *testing.T) (*platformdb.PGStore, *PGStore) {
	t.Helper()
	adminDSN := os.Getenv("DATABASE_URL_TEST")
	if adminDSN == "" {
		t.Skip("DATABASE_URL_TEST not set")
	}
	ctx := context.Background()
	ps, err := platformdb.NewPGStore(ctx, provisionAppRole(ctx, t, adminDSN))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(ps.DB().Close)
	return ps, NewPGStore(ps.DB())
}

func pgView(t *testing.T, tenant, cmd string) View {
	t.Helper()
	v, res := NewValidator(nil).Validate(View{
		Name: "Port states", Command: cmd,
		Extract: &Extract{Pattern: portPattern, Fields: []Field{{Group: "port", Label: "Port"}}},
		Redact:  []Redaction{{Pattern: `SN[0-9A-Z]{8}`, Label: "serials"}},
	})
	if !res.OK {
		t.Fatal(res.First())
	}
	v.TenantID = tenant
	v.CreatedBy = "alice"
	return v
}

func TestOutputViewRoundTripPG(t *testing.T) {
	_, st := pgFixture(t)
	ctx := context.Background()
	a, err := st.Create(ctx, pgView(t, "t-a", "show interfaces"))
	if err != nil {
		t.Fatal(err)
	}
	back, err := st.Get(ctx, "t-a", a.ID)
	if err != nil {
		t.Fatal(err)
	}
	if back.TenantID != "t-a" || back.Extract == nil || back.Extract.Fields[0].Label != "Port" || len(back.Redact) != 1 || back.Version != 1 {
		t.Fatalf("round-trip lost fields: %+v", back)
	}
	next := pgView(t, "t-a", "show interfaces")
	next.Name = "Renamed"
	next.CreatedBy = "mallory"
	upd, err := st.Update(ctx, "t-a", a.ID, next)
	if err != nil {
		t.Fatal(err)
	}
	if upd.Version != 2 || upd.CreatedBy != "alice" || upd.Name != "Renamed" {
		t.Fatalf("update: %+v", upd)
	}
	// The stored view shapes output exactly like the in-memory one.
	res, err := Resolver{Store: st}.Shape(ctx, "t-a", "arista-eos", "show interfaces", showInterfaces)
	if err != nil || len(res.Rows) != 3 || res.Hidden != 1 {
		t.Fatalf("shape from PG: %+v %v", res, err)
	}
	if err := st.Delete(ctx, "t-a", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "t-a", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestOutputViewUniqueAndCeilingPG(t *testing.T) {
	_, st := pgFixture(t)
	ctx := context.Background()
	if _, err := st.Create(ctx, pgView(t, "t-a", "show interfaces")); err != nil {
		t.Fatal(err)
	}
	if _, err := st.Create(ctx, pgView(t, "t-a", "SHOW  interfaces")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := st.Create(ctx, pgView(t, "t-b", "show interfaces")); err != nil {
		t.Fatalf("another tenant may have the same command: %v", err)
	}
	for i := 1; i < MaxViewsPerTenant; i++ {
		if _, err := st.Create(ctx, pgView(t, "t-a", "show interfaces x"+itoa(i))); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.Create(ctx, pgView(t, "t-a", "show over")); !errors.Is(err, ErrFull) {
		t.Fatalf("over the ceiling: %v", err)
	}
}

func TestOutputViewRLSIsolationPG(t *testing.T) {
	ps, st := pgFixture(t)
	ctx := context.Background()
	a, err := st.Create(ctx, pgView(t, "t-a", "show interfaces"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "t-b", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RLS LEAK: t-b read t-a's view (%v)", err)
	}
	if _, err := st.Update(ctx, "t-b", a.ID, pgView(t, "t-b", "show interfaces")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RLS LEAK: t-b updated t-a's view (%v)", err)
	}
	if err := st.Delete(ctx, "t-b", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("RLS LEAK: t-b deleted t-a's view (%v)", err)
	}
	if l, err := st.List(ctx, "t-b"); err != nil || len(l) != 0 {
		t.Fatalf("RLS LEAK: t-b listed %d views (%v)", len(l), err)
	}
	err = ps.DB().WithTenant(ctx, "t-b", false, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM tac_output_views`).Scan(&n); err != nil {
			return err
		}
		if n != 0 {
			t.Fatalf("RLS LEAK: an unfiltered SELECT as t-b saw %d rows", n)
		}
		_, err := tx.Exec(ctx, `DELETE FROM tac_output_views`)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.Get(ctx, "t-a", a.ID); err != nil {
		t.Fatalf("RLS LEAK: an unfiltered DELETE as t-b removed t-a's view (%v)", err)
	}
	err = ps.DB().WithTenant(ctx, "t-b", false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO tac_output_views (tenant_id, view_id, name, data)
		    VALUES ('t-a', 'ov-000000000000000000000001', 'forged', '{}'::jsonb)`)
		return err
	})
	var pe *pgconn.PgError
	if !errors.As(err, &pe) || pe.Code != "42501" {
		t.Fatalf("a cross-tenant insert: %v, want insufficient_privilege 42501", err)
	}
}

func TestOutputViewDatabaseRefusesBadRowsPG(t *testing.T) {
	ps, _ := pgFixture(t)
	ctx := context.Background()
	for name, stmt := range map[string]string{
		"bad id":       `INSERT INTO tac_output_views (tenant_id, view_id, name, data) VALUES ('t-a', 'x', 'n', '{}'::jsonb)`,
		"empty name":   `INSERT INTO tac_output_views (tenant_id, view_id, name, data) VALUES ('t-a', 'ov-000000000000000000000002', '', '{}'::jsonb)`,
		"oversize doc": `INSERT INTO tac_output_views (tenant_id, view_id, name, data) VALUES ('t-a', 'ov-000000000000000000000003', 'n', jsonb_build_object('x', repeat('a', 70000)))`,
	} {
		err := ps.DB().WithTenant(ctx, "t-a", false, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, stmt)
			return err
		})
		var pe *pgconn.PgError
		if !errors.As(err, &pe) || pe.Code != "23514" {
			t.Fatalf("%s: %v, want check_violation 23514", name, err)
		}
	}
}

func TestOutputViewFileImportPG(t *testing.T) {
	_, st := pgFixture(t)
	ctx := context.Background()
	fs := NewFileStore("")
	a, err := fs.Create(ctx, pgView(t, "t-a", "show interfaces"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Create(ctx, pgView(t, "t-b", "show interfaces")); err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(map[string][]View{"t-a": mustList(t, fs, "t-a"), "t-b": mustList(t, fs, "t-b")})
	if err != nil {
		t.Fatal(err)
	}
	n, err := ImportFile(ctx, st.db, raw)
	if err != nil || n != 2 {
		t.Fatalf("import: %d, %v", n, err)
	}
	if c, err := CountRows(ctx, st.db); err != nil || c != 2 {
		t.Fatalf("count: %d, %v", c, err)
	}
	got, err := st.Get(ctx, "t-a", a.ID)
	if err != nil || got.CreatedAt.IsZero() || got.Version != 1 || got.Extract == nil {
		t.Fatalf("imported row: %+v, %v", got, err)
	}
	if _, err := st.Get(ctx, "t-b", a.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an imported row is visible to another tenant: %v", err)
	}
}

func TestOutputViewRollbackPG(t *testing.T) {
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
	if _, err := NewPGStore(ps.DB()).Create(ctx, pgView(t, "t-a", "show interfaces")); err != nil {
		t.Fatal(err)
	}
	down, err := os.ReadFile("../platformdb/migrations/rollback/0081_tac_output_views.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(ctx); err != nil {
			t.Logf("close: %v", err)
		}
	}()
	if _, err := conn.Exec(ctx, string(down)); err != nil {
		t.Fatalf("down: %v", err)
	}
	var tables, rows int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM pg_tables WHERE tablename = 'tac_output_views'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version = '0081_tac_output_views.sql'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if tables != 0 || rows != 0 {
		t.Fatalf("after down: %d tables, %d schema_migrations rows, want 0 and 0", tables, rows)
	}
}
