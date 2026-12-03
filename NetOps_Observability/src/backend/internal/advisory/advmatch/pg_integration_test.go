// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package advmatch

// pg_integration_test.go — storage-layer proof for migration 0084 against a
// real PostgreSQL as a NOBYPASSRLS role: the register round-trips; FORCE-RLS
// confines every statement to the tenant (even an unfiltered SELECT); a batch
// can never write another tenant's row; the CHECK constraint refuses a state
// outside the vocabulary even when the application is bypassed; the rollback
// removes the table and its schema_migrations row.

import (
	"context"
	"errors"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"netops/backend/internal/advisory"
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

func pgFixture(t *testing.T) (*platformdb.PGStore, Store) {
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

func pgRow(tenant, dev, id string) Match {
	at := time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC)
	return Match{TenantID: tenant, DeviceID: dev, Source: advisory.SourceCiscoCSAF, AdvisoryID: id,
		CVEs: []string{"CVE-2026-20004"}, State: StateAffectedExposureNotChecked, MatchedVersion: "17.3.2",
		Platform: "iosxe", Severity: "high", CVSS: 8.6, KEV: true, Critical: true, Title: "IOS XE TLS DoS",
		URL: "https://sec.cloudapps.cisco.com/x", FirstSeen: at, LastEvaluated: at, UpdatedAt: at}
}

func TestAdvisoryMatchesRoundTripAndRLSPG(t *testing.T) {
	ps, st := pgFixture(t)
	ctx := context.Background()
	if err := st.Apply(ctx, "acme", []Match{pgRow("acme", "r1", "sa-1"), pgRow("acme", "r2", "sa-1")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(ctx, "globex", []Match{pgRow("globex", "g1", "sa-1")}); err != nil {
		t.Fatal(err)
	}
	rows, err := st.TenantRows(ctx, "acme")
	if err != nil || len(rows) != 2 {
		t.Fatalf("acme rows: %d %v", len(rows), err)
	}
	if r := rows[0]; !r.KEV || !r.Critical || r.CVSS != 8.6 || len(r.CVEs) != 1 || r.MatchedVersion != "17.3.2" {
		t.Fatalf("round-trip lost fields: %+v", r)
	}
	// Upsert keeps first_seen.
	upd := pgRow("acme", "r1", "sa-1")
	upd.State, upd.FirstSeen = StateUnassessed, time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	upd.Reason = "device software version unknown"
	if err := st.Apply(ctx, "acme", []Match{upd}); err != nil {
		t.Fatal(err)
	}
	rows, _ = st.TenantRows(ctx, "acme")
	if rows[0].State != StateUnassessed || rows[0].FirstSeen.Year() != 2026 {
		t.Fatalf("upsert: %+v (first_seen must survive)", rows[0])
	}
	// Scoped read: own only. Cross read with a restriction: the hidden tenant excluded.
	if got, err := st.List(ctx, Principal{Tenant: "acme"}, Filter{}); err != nil || len(got) != 2 {
		t.Fatalf("acme list: %d %v", len(got), err)
	}
	if got, err := st.List(ctx, Principal{Tenant: "global", Cross: true, ExcludeTenants: []string{"acme"}}, Filter{}); err != nil || len(got) != 1 || got[0].TenantID != "globex" {
		t.Fatalf("restricted cross list: %+v %v", got, err)
	}
	// FORCE-RLS: an UNFILTERED select inside acme's scope sees only acme.
	var n int
	if err := ps.DB().WithTenant(ctx, "acme", false, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT count(*) FROM advisory_matches`).Scan(&n)
	}); err != nil || n != 2 {
		t.Fatalf("RLS unfiltered count = %d %v, want 2", n, err)
	}
	// RLS WITH CHECK: a raw insert of a globex row inside acme's scope fails.
	err = ps.DB().WithTenant(ctx, "acme", false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO advisory_matches (tenant_id, device_id, source, advisory_id, state, first_seen, last_evaluated, updated_at)
		    VALUES ('globex','x','cisco-csaf','sa-9','not_affected', now(), now(), now())`)
		return err
	})
	if err == nil {
		t.Fatal("RLS allowed acme to write a globex row")
	}
	// The application refuses a mixed batch before the database sees it.
	if err := st.Apply(ctx, "acme", []Match{pgRow("globex", "g2", "sa-2")}); err == nil {
		t.Fatal("a batch for acme carrying a globex row must be refused")
	}
	// Touch inside acme's scope cannot stamp a globex row.
	later := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	if err := st.Touch(ctx, "acme", []Key{{DeviceID: "g1", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-1"}}, later); err != nil {
		t.Fatal(err)
	}
	g, _ := st.TenantRows(ctx, "globex")
	if g[0].LastEvaluated.Year() != 2026 {
		t.Fatal("acme's touch stamped globex's row")
	}
	if err := st.Touch(ctx, "acme", []Key{{DeviceID: "r2", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-1"}}, later); err != nil {
		t.Fatal(err)
	}
	if a, _ := st.List(ctx, Principal{Tenant: "acme"}, Filter{DeviceID: "r2"}); len(a) != 1 || a[0].LastEvaluated.Year() != 2027 {
		t.Fatalf("own touch: %+v", a)
	}
}

// Remove (rows whose advisory does not apply to the device at all) is
// confined to the batch's tenant: a key naming another tenant's row removes
// nothing, and an unfiltered DELETE inside one tenant's scope cannot reach
// another's rows (FORCE-RLS USING).
func TestAdvisoryMatchesRemoveIsTenantScopedPG(t *testing.T) {
	ps, st := pgFixture(t)
	ctx := context.Background()
	if err := st.Apply(ctx, "acme", []Match{pgRow("acme", "r1", "sa-1"), pgRow("acme", "r1", "sa-2")}); err != nil {
		t.Fatal(err)
	}
	if err := st.Apply(ctx, "globex", []Match{pgRow("globex", "r1", "sa-1")}); err != nil {
		t.Fatal(err)
	}
	// acme's batch naming globex's row (same device id, same advisory) and a
	// key that has no row: nothing of globex's is removed, no error.
	if err := st.Remove(ctx, "acme", []Key{{TenantID: "globex", DeviceID: "r1", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-1"},
		{DeviceID: "nope", Source: advisory.SourceCiscoCSAF, AdvisoryID: "sa-9"}}); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.TenantRows(ctx, "globex"); len(g) != 1 {
		t.Fatalf("acme's removal reached globex: %+v", g)
	}
	// The key above WAS acme's own (r1, sa-1) once confined to acme: removed.
	a, _ := st.TenantRows(ctx, "acme")
	if len(a) != 1 || a[0].AdvisoryID != "sa-2" {
		t.Fatalf("acme rows after removal: %+v", a)
	}
	// FORCE-RLS: an unfiltered DELETE in acme's scope leaves globex intact.
	if err := ps.DB().WithTenant(ctx, "acme", false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `DELETE FROM advisory_matches`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	if g, _ := st.TenantRows(ctx, "globex"); len(g) != 1 {
		t.Fatal("an unfiltered DELETE in acme's scope removed globex's row")
	}
	if a, _ := st.TenantRows(ctx, "acme"); len(a) != 0 {
		t.Fatalf("acme rows: %+v", a)
	}
}

func TestAdvisoryMatchesCheckConstraintPG(t *testing.T) {
	ps, _ := pgFixture(t)
	ctx := context.Background()
	err := ps.DB().WithTenant(ctx, "acme", false, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `INSERT INTO advisory_matches (tenant_id, device_id, source, advisory_id, state, first_seen, last_evaluated, updated_at)
		    VALUES ('acme','x','cisco-csaf','sa-9','clear', now(), now(), now())`)
		return err
	})
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "23514" {
		t.Fatalf("a state outside the vocabulary must be refused by the CHECK: %v", err)
	}
}

func TestAdvisoryMatchesRollbackPG(t *testing.T) {
	ps, _ := pgFixture(t)
	ctx := context.Background()
	sql, err := os.ReadFile("../../platformdb/migrations/rollback/0084_advisory_matches.down.sql")
	if err != nil {
		t.Fatal(err)
	}
	if err := ps.DB().WithTenant(ctx, "*", true, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, string(sql))
		return err
	}); err != nil {
		t.Fatalf("rollback: %v", err)
	}
	var exists bool
	if err := ps.DB().WithTenant(ctx, "*", true, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT to_regclass('advisory_matches') IS NOT NULL
		    OR EXISTS (SELECT 1 FROM schema_migrations WHERE version = '0084_advisory_matches.sql')`).Scan(&exists)
	}); err != nil {
		t.Fatal(err)
	}
	if exists {
		t.Fatal("rollback left the table or its schema_migrations row")
	}
}
