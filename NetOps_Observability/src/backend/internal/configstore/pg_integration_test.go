// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package configstore

// pg_integration_test.go — the version register against a REAL PostgreSQL, as a
// NOBYPASSRLS role so the 0038 tenant_iso FORCE policy is genuinely in force.
// Focus: the AUTOMATIC golden baseline (migration 0082, owner decision
// 2026-12-01).
//
// Proven here, by the database itself:
//   - SetAutoGolden is ONE conditional UPDATE: it marks only a device with no
//     golden, never replaces a manual one, and refuses a failed or absent row;
//   - SetGolden replaces an auto baseline and clears golden_auto;
//   - concurrent manual and automatic writes always end with the operator's
//     choice as the only golden, and the manual write never fails (the shared
//     per-device advisory lock);
//   - a capture refresh (Put ON CONFLICT) never touches golden/golden_auto;
//   - RLS: another tenant can neither see nor set this tenant's auto baseline,
//     and its golden on the same device id does not block this tenant's;
//   - migration 0082 adds golden_auto NOT NULL DEFAULT FALSE with FORCE RLS
//     intact, the file import carries it, and the rollback removes the column
//     and its schema_migrations row.

import (
	"context"
	"errors"
	"net/url"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"netops/backend/internal/platformdb"
)

// provisionAppRole is the root package's helper of the same name (tests there
// are not importable). It leaves a clean schema and a non-superuser DSN.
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

func pgFixture(t *testing.T) (string, *platformdb.PGStore, Store) {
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

func pgSeed(t *testing.T, s Store, tenant, device, seed string, at time.Time) Version {
	t.Helper()
	v := Version{
		TenantID: tenant, DeviceID: device, SHA: SHA256Hex(seed), CapturedAt: at,
		SizeBytes: int64(len(seed)), BlobRef: tenant + "/" + device + "/" + SHA256Hex(seed),
		Vendor: string(VendorCisco), Status: StatusOK, Drift: DriftUnknown,
	}
	if err := s.Put(context.Background(), tenant, false, v); err != nil {
		t.Fatalf("Put: %v", err)
	}
	return v
}

func pgGoldens(t *testing.T, s Store, tenant, device string) []Version {
	t.Helper()
	rows, err := s.List(context.Background(), tenant, false, device)
	if err != nil {
		t.Fatal(err)
	}
	out := []Version{}
	for _, r := range rows {
		if r.Golden {
			out = append(out, r)
		}
	}
	return out
}

func TestAutoGoldenConditionalUpdatePG(t *testing.T) {
	_, _, s := pgFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	a := pgSeed(t, s, "acme", "d1", "cfg-a", at)
	b := pgSeed(t, s, "acme", "d1", "cfg-b", at.Add(time.Hour))
	failed := Version{TenantID: "acme", DeviceID: "d1", SHA: failureSHA("d1", at.Add(2*time.Hour)),
		CapturedAt: at.Add(2 * time.Hour), Status: StatusFailed, Error: "unreachable", Drift: DriftUnknown}
	if err := s.Put(ctx, "acme", false, failed); err != nil {
		t.Fatal(err)
	}

	if _, err := s.SetAutoGolden(ctx, "acme", false, "d1", failed.SHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("auto golden on a failed capture = %v, want ErrNotFound", err)
	}
	if _, err := s.SetAutoGolden(ctx, "acme", false, "d1", SHA256Hex("absent")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("auto golden on an absent sha = %v, want ErrNotFound", err)
	}

	set, err := s.SetAutoGolden(ctx, "acme", false, "d1", a.SHA)
	if err != nil || !set {
		t.Fatalf("first auto golden = (%v, %v), want (true, nil)", set, err)
	}
	g, ok, err := s.Golden(ctx, "acme", false, "d1")
	if err != nil || !ok || g.SHA != a.SHA || !g.GoldenAuto {
		t.Fatalf("Golden() = %+v ok=%v err=%v, want a, auto", g, ok, err)
	}
	// A second automatic set never moves it.
	if set, err := s.SetAutoGolden(ctx, "acme", false, "d1", b.SHA); err != nil || set {
		t.Fatalf("second auto golden = (%v, %v), want (false, nil)", set, err)
	}
	// A capture refresh of the golden row keeps both marks (ON CONFLICT list).
	refresh := a
	refresh.CapturedAt = at.Add(3 * time.Hour)
	if err := s.Put(ctx, "acme", false, refresh); err != nil {
		t.Fatal(err)
	}
	if g, _, _ := s.Golden(ctx, "acme", false, "d1"); g.SHA != a.SHA || !g.GoldenAuto {
		t.Fatalf("a capture refresh changed the baseline: %+v", g)
	}

	// The operator's choice replaces it and clears the flag…
	if err := s.SetGolden(ctx, "acme", false, "d1", b.SHA); err != nil {
		t.Fatal(err)
	}
	gs := pgGoldens(t, s, "acme", "d1")
	if len(gs) != 1 || gs[0].SHA != b.SHA || gs[0].GoldenAuto {
		t.Fatalf("goldens after the manual choice = %+v", gs)
	}
	if old, _ := s.Get(ctx, "acme", false, "d1", a.SHA); old.Golden || old.GoldenAuto {
		t.Fatalf("the replaced auto baseline kept a mark: %+v", old)
	}
	// …and automation never takes it back.
	if set, err := s.SetAutoGolden(ctx, "acme", false, "d1", a.SHA); err != nil || set {
		t.Fatalf("auto golden over a manual one = (%v, %v), want (false, nil)", set, err)
	}
	if gs := pgGoldens(t, s, "acme", "d1"); len(gs) != 1 || gs[0].SHA != b.SHA || gs[0].GoldenAuto {
		t.Fatalf("automation moved the operator's golden: %+v", gs)
	}
	// Confirming the auto baseline itself makes it manual.
	_, _, s2 := pgFixture(t)
	c := pgSeed(t, s2, "acme", "d9", "cfg-c", at)
	if set, err := s2.SetAutoGolden(ctx, "acme", false, "d9", c.SHA); err != nil || !set {
		t.Fatalf("auto golden = (%v, %v)", set, err)
	}
	if err := s2.SetGolden(ctx, "acme", false, "d9", c.SHA); err != nil {
		t.Fatal(err)
	}
	if g, _, _ := s2.Golden(ctx, "acme", false, "d9"); g.SHA != c.SHA || g.GoldenAuto {
		t.Fatalf("confirming the auto baseline left it automatic: %+v", g)
	}
}

// TestAutoGoldenRaceAgainstManualPG: whichever lands first, the operator's choice
// ends up the only golden, and the manual write never fails on the unique index.
func TestAutoGoldenRaceAgainstManualPG(t *testing.T) {
	_, _, s := pgFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	for i := 0; i < 40; i++ {
		device := "race-" + string(rune('a'+i%26)) + string(rune('a'+i/26))
		auto := pgSeed(t, s, "acme", device, "captured-"+device, at)
		manual := pgSeed(t, s, "acme", device, "chosen-"+device, at.Add(-time.Hour))
		start := make(chan struct{})
		var wg sync.WaitGroup
		var autoErr, manErr error
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, autoErr = s.SetAutoGolden(ctx, "acme", false, device, auto.SHA)
		}()
		go func() {
			defer wg.Done()
			<-start
			manErr = s.SetGolden(ctx, "acme", false, device, manual.SHA)
		}()
		close(start)
		wg.Wait()
		if autoErr != nil || manErr != nil {
			t.Fatalf("iteration %d: auto=%v manual=%v", i, autoErr, manErr)
		}
		gs := pgGoldens(t, s, "acme", device)
		if len(gs) != 1 || gs[0].SHA != manual.SHA || gs[0].GoldenAuto {
			t.Fatalf("iteration %d: goldens = %+v, want only the manual choice", i, gs)
		}
	}
}

// TestAutoGoldenRLSIsolationPG — §3a: tenant B cannot see or affect tenant A's
// auto baseline, and B's golden on the same device id does not count as A's.
func TestAutoGoldenRLSIsolationPG(t *testing.T) {
	_, _, s := pgFixture(t)
	ctx := context.Background()
	at := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	acme := pgSeed(t, s, "acme", "edge-1", "acme-cfg", at)
	globex := pgSeed(t, s, "globex", "edge-1", "globex-cfg", at)

	if err := s.SetGolden(ctx, "globex", false, "edge-1", globex.SHA); err != nil {
		t.Fatal(err)
	}
	set, err := s.SetAutoGolden(ctx, "acme", false, "edge-1", acme.SHA)
	if err != nil || !set {
		t.Fatalf("globex's golden blocked acme's auto baseline: (%v, %v)", set, err)
	}

	// globex sees only its own golden, never acme's auto mark.
	if g, ok, _ := s.Golden(ctx, "globex", false, "edge-1"); !ok || g.SHA != globex.SHA || g.GoldenAuto || g.TenantID != "globex" {
		t.Fatalf("globex Golden() = %+v ok=%v", g, ok)
	}
	if _, err := s.Get(ctx, "globex", false, "edge-1", acme.SHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("CROSS-TENANT LEAK: globex reads acme's version: %v", err)
	}
	// globex cannot set, replace or clear acme's baseline.
	if _, err := s.SetAutoGolden(ctx, "globex", false, "edge-1", acme.SHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("globex SetAutoGolden on acme's row = %v, want ErrNotFound", err)
	}
	if err := s.SetGolden(ctx, "globex", false, "edge-1", acme.SHA); !errors.Is(err, ErrNotFound) {
		t.Fatalf("globex SetGolden on acme's row = %v, want ErrNotFound", err)
	}
	// globex's own SetGolden (on its own row) cleared only globex's rows.
	if err := s.SetGolden(ctx, "globex", false, "edge-1", globex.SHA); err != nil {
		t.Fatal(err)
	}
	if g, ok, _ := s.Golden(ctx, "acme", false, "edge-1"); !ok || g.SHA != acme.SHA || !g.GoldenAuto {
		t.Fatalf("globex's writes affected acme's auto baseline: %+v ok=%v", g, ok)
	}
}

func TestGoldenAutoMigrationAndImportPG(t *testing.T) {
	dsn, ps, s := pgFixture(t)
	ctx := context.Background()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := conn.Close(ctx); err != nil {
			t.Logf("close: %v", err)
		}
	}()
	var nullable, def string
	if err := conn.QueryRow(ctx, `SELECT is_nullable, coalesce(column_default, '')
	    FROM information_schema.columns
	    WHERE table_name = 'config_backup_versions' AND column_name = 'golden_auto'`).Scan(&nullable, &def); err != nil {
		t.Fatalf("golden_auto column: %v", err)
	}
	if nullable != "NO" || def != "false" {
		t.Fatalf("golden_auto nullable=%s default=%q, want NO and false", nullable, def)
	}
	var rls, force bool
	if err := conn.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class
	    WHERE relname = 'config_backup_versions'`).Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Fatalf("config_backup_versions RLS=%v FORCE=%v, want both", rls, force)
	}

	// The file register's golden_auto survives the file → Postgres import, and a
	// stray auto flag on a non-golden row is not carried.
	raw := []byte(`[
	  {"tenant_id":"acme","device_id":"imp","sha":"` + SHA256Hex("i1") + `","captured_at":"2026-12-01T09:00:00Z","status":"ok","golden":true,"golden_auto":true},
	  {"tenant_id":"acme","device_id":"imp","sha":"` + SHA256Hex("i2") + `","captured_at":"2026-12-01T10:00:00Z","status":"ok","golden_auto":true}
	]`)
	if n, err := ImportFile(ctx, ps.DB(), raw); err != nil || n != 2 {
		t.Fatalf("ImportFile = (%d, %v)", n, err)
	}
	g, ok, err := s.Golden(ctx, "acme", false, "imp")
	if err != nil || !ok || g.SHA != SHA256Hex("i1") || !g.GoldenAuto {
		t.Fatalf("imported Golden() = %+v ok=%v err=%v", g, ok, err)
	}
	if other, _ := s.Get(ctx, "acme", false, "imp", SHA256Hex("i2")); other.GoldenAuto {
		t.Fatalf("a non-golden row imported as an auto baseline: %+v", other)
	}
}

func TestGoldenAutoRollbackPG(t *testing.T) {
	dsn, _, s := pgFixture(t)
	ctx := context.Background()
	v := pgSeed(t, s, "acme", "d1", "cfg", time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC))
	if set, err := s.SetAutoGolden(ctx, "acme", false, "d1", v.SHA); err != nil || !set {
		t.Fatalf("SetAutoGolden = (%v, %v)", set, err)
	}
	down, err := os.ReadFile("../platformdb/migrations/rollback/0082_config_backup_golden_auto.down.sql")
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
	var cols, rows, goldens int
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
	    WHERE table_name = 'config_backup_versions' AND column_name = 'golden_auto'`).Scan(&cols); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations
	    WHERE version = '0082_config_backup_golden_auto.sql'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	// The app role is subject to FORCE RLS; bind the GUC so the count is real.
	if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', 'acme', false)`); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM config_backup_versions WHERE golden`).Scan(&goldens); err != nil {
		t.Fatal(err)
	}
	if cols != 0 || rows != 0 || goldens != 1 {
		t.Fatalf("after down: %d columns, %d schema_migrations rows, %d goldens; want 0, 0, 1", cols, rows, goldens)
	}
}
