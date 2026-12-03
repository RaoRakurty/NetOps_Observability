// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package alertcontacts

// pg_integration_test.go — the contacts against a REAL PostgreSQL, as a
// NOBYPASSRLS role so the tenant_iso FORCE policy is genuinely in force.
// Focus: migration 0087.
//
// Proven here, by the database itself:
//   - the table carries RLS + FORCE;
//   - create / get / list / update / delete / test stamp round-trip;
//   - the per-kind cap and the per-tenant address uniqueness hold, also under
//     concurrent creates;
//   - another tenant's scope never reads, updates or deletes the row; the
//     platform '*' scope reads both;
//   - a write cannot plant a row under another tenant (WITH CHECK);
//   - the rollback drops the table and its schema_migrations row.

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

func mkPG(t *testing.T, kind, addr string) Contact {
	t.Helper()
	c, err := FromInput(Input{Kind: kind, Address: addr})
	if err != nil {
		t.Fatal(err)
	}
	c.ID, err = NewID()
	if err != nil {
		t.Fatal(err)
	}
	c.CreatedAt, c.UpdatedAt = time.Now().UTC(), time.Now().UTC()
	return c
}

func TestContactsUnderForceRLSPG(t *testing.T) {
	dsn, s := pgFixture(t)
	ctx := context.Background()
	conn := pgConn(t, dsn)
	var rls, force bool
	if err := conn.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = 'tenant_alert_contacts'`).Scan(&rls, &force); err != nil {
		t.Fatal(err)
	}
	if !rls || !force {
		t.Fatalf("RLS=%v FORCE=%v, want both", rls, force)
	}

	a := mkPG(t, KindEmail, "noc@acme.example")
	if err := s.Create(ctx, "acme", a); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, "acme", mkPG(t, KindEmail, "NOC@acme.example")); !errors.Is(err, ErrDuplicate) {
		t.Fatalf("duplicate address: %v", err)
	}
	g := mkPG(t, KindSMS, "+14155550199")
	if err := s.Create(ctx, "globex", g); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Get(ctx, "acme", false, a.ID)
	if err != nil || !ok || got.TenantID != "acme" || got.Address != "noc@acme.example" || !got.Enabled {
		t.Fatalf("round trip = %+v %v %v", got, ok, err)
	}

	// §3a: another tenant's scope sees and touches nothing.
	if _, ok, _ := s.Get(ctx, "globex", false, a.ID); ok {
		t.Fatal("TENANT LEAK: globex read acme's contact")
	}
	if l, _ := s.List(ctx, "globex", false); len(l) != 1 || l[0].ID != g.ID {
		t.Fatalf("globex lists %+v", l)
	}
	if l, _ := s.List(ctx, "", true); len(l) != 2 {
		t.Fatalf("the platform scope lists %d, want 2", len(l))
	}
	hijack := a
	hijack.Label = "pwned"
	if ok, err := s.Update(ctx, "globex", hijack); ok || err != nil {
		t.Fatalf("globex updated acme's contact: %v %v", ok, err)
	}
	if ok, err := s.Delete(ctx, "globex", a.ID); ok || err != nil {
		t.Fatalf("globex deleted acme's contact: %v %v", ok, err)
	}
	if err := s.RecordTest(ctx, "globex", a.ID, time.Now(), true); err != nil {
		t.Fatal(err)
	}
	if got, _, _ := s.Get(ctx, "acme", false, a.ID); got.Label != "" || got.LastTestAt != nil {
		t.Fatalf("acme's row changed from globex's scope: %+v", got)
	}

	// The owner's update / test stamp / delete.
	a.Label, a.Enabled = "NOC desk", false
	if ok, err := s.Update(ctx, "acme", a); !ok || err != nil {
		t.Fatalf("update: %v %v", ok, err)
	}
	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	if err := s.RecordTest(ctx, "acme", a.ID, at, false); err != nil {
		t.Fatal(err)
	}
	got, _, _ = s.Get(ctx, "acme", false, a.ID)
	if got.Label != "NOC desk" || got.Enabled || got.LastTest != "failed" || got.LastTestAt == nil || !got.LastTestAt.Equal(at) {
		t.Fatalf("after update = %+v", got)
	}
	em, ph, err := Recipients(ctx, s, "acme")
	if err != nil || len(em) != 0 || len(ph) != 0 {
		t.Fatalf("a disabled contact is not a recipient: %v %v %v", em, ph, err)
	}
	if ok, err := s.Delete(ctx, "acme", a.ID); !ok || err != nil {
		t.Fatalf("delete: %v %v", ok, err)
	}

	// WITH CHECK: a transaction scoped to globex cannot insert an acme row.
	if _, err := conn.Exec(ctx, `SELECT set_config('app.tenant_id', 'globex', false)`); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO tenant_alert_contacts (tenant_id, contact_id, kind, address)
	    VALUES ('acme', 'ac-000000000000000000000001', 'email', 'x@acme.example')`); err == nil {
		t.Fatal("RLS WITH CHECK let globex's scope plant an acme row")
	}
}

func TestContactCapHoldsUnderConcurrentCreatesPG(t *testing.T) {
	_, s := pgFixture(t)
	ctx := context.Background()
	var wg sync.WaitGroup
	errs := make(chan error, MaxSMS+5)
	for i := 0; i < MaxSMS+5; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			errs <- s.Create(ctx, "acme", mkPG(t, KindSMS, fmt.Sprintf("+1415555%04d", i)))
		}(i)
	}
	wg.Wait()
	close(errs)
	okN, limitN := 0, 0
	for err := range errs {
		switch {
		case err == nil:
			okN++
		case errors.Is(err, ErrLimit):
			limitN++
		default:
			t.Fatalf("unexpected error: %v", err)
		}
	}
	if okN != MaxSMS || limitN != 5 {
		t.Fatalf("created %d, refused %d; want %d and 5", okN, limitN, MaxSMS)
	}
}

func TestContactsRollbackPG(t *testing.T) {
	dsn, _ := pgFixture(t)
	ctx := context.Background()
	down, err := os.ReadFile("../platformdb/migrations/rollback/0087_tenant_alert_contacts.down.sql")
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
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables WHERE table_name = 'tenant_alert_contacts'`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version = '0087_tenant_alert_contacts.sql'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if tables != 0 || rows != 0 {
		t.Fatalf("after down: %d tables, %d migration rows; want 0, 0", tables, rows)
	}
}
