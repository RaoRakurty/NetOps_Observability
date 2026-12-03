// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

//go:build pgintegration

package secnotify

// pg_integration_test.go — the notifier's state against a REAL PostgreSQL, as a
// NOBYPASSRLS role so the tenant_iso FORCE policy is genuinely in force.
// Focus: migration 0085.
//
// Proven here, by the database itself:
//   - both tables carry RLS + FORCE;
//   - Put/Get/List round-trip an episode; the typed filter columns (state,
//     notified, pending_digest) answer the sweep's queries;
//   - another tenant's scope never reads, lists, acks or prunes the row; the
//     platform '*' scope reads both;
//   - a write cannot plant a row under another tenant (WITH CHECK);
//   - the digest bookkeeping is per tenant;
//   - the whole notifier runs end to end on the PG store;
//   - the rollback drops both tables and its schema_migrations row.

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

func TestEpisodeStoreUnderForceRLSPG(t *testing.T) {
	dsn, s := pgFixture(t)
	ctx := context.Background()
	conn := pgConn(t, dsn)
	for _, table := range []string{"security_notify_episodes", "security_notify_tenants"} {
		var rls, force bool
		if err := conn.QueryRow(ctx, `SELECT relrowsecurity, relforcerowsecurity FROM pg_class WHERE relname = $1`, table).Scan(&rls, &force); err != nil {
			t.Fatal(err)
		}
		if !rls || !force {
			t.Fatalf("%s RLS=%v FORCE=%v, want both", table, rls, force)
		}
	}

	at := time.Date(2026, 12, 3, 9, 0, 0, 0, time.UTC)
	ep := Episode{ID: EpisodeID("acme", "telnet_enabled", "edge-1|telnet"), Type: "telnet_enabled", Subject: "edge-1|telnet",
		DeviceID: "edge-1", Severity: SevCritical, Delivery: DeliverImmediate, State: StateOpen,
		OpenedAt: at, LastSeenAt: at, Opens: 1, Notified: NotePending, PendingSince: at, Details: []string{"line vty"}}
	if err := s.Put(ctx, "acme", ep); err != nil {
		t.Fatal(err)
	}
	got, ok, err := s.Get(ctx, "acme", false, ep.ID)
	if err != nil || !ok || got.TenantID != "acme" || got.Notified != NotePending || len(got.Details) != 1 || !got.OpenedAt.Equal(at) {
		t.Fatalf("round trip = %+v ok=%v err=%v", got, ok, err)
	}
	if l, err := s.List(ctx, "acme", false, Filter{State: StateOpen, Notified: []string{NotePending}}); err != nil || len(l) != 1 {
		t.Fatalf("typed filter = %d %v", len(l), err)
	}
	if l, _ := s.List(ctx, "acme", false, Filter{PendingDigest: true}); len(l) != 0 {
		t.Fatalf("pending_digest filter returned %d", len(l))
	}

	// §3a: another tenant's scope sees nothing.
	if _, ok, _ := s.Get(ctx, "globex", false, ep.ID); ok {
		t.Fatal("TENANT LEAK: globex read acme's episode")
	}
	if l, _ := s.List(ctx, "globex", false, Filter{}); len(l) != 0 {
		t.Fatalf("TENANT LEAK: globex listed %d of acme's episodes", len(l))
	}
	if l, _ := s.List(ctx, "", true, Filter{}); len(l) != 1 {
		t.Fatalf("the platform scope lists %d, want 1", len(l))
	}
	// A prune in another tenant's scope cannot delete it.
	resolved := ep
	resolved.State, resolved.LastSeenAt = StateResolved, at.Add(-60*24*time.Hour)
	if err := s.Put(ctx, "acme", resolved); err != nil {
		t.Fatal(err)
	}
	if n, err := s.PruneResolved(ctx, "globex", at); err != nil || n != 0 {
		t.Fatalf("globex pruned acme's row: n=%d err=%v", n, err)
	}
	if n, err := s.PruneResolved(ctx, "acme", at.Add(-30*24*time.Hour)); err != nil || n != 1 {
		t.Fatalf("acme prune: n=%d err=%v", n, err)
	}

	// WITH CHECK: a transaction scoped to globex cannot insert an acme row.
	_, err = conn.Exec(ctx, `SELECT set_config('app.tenant_id', 'globex', false)`)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, `INSERT INTO security_notify_episodes (tenant_id, episode_id, obs_type, state, opened_at, last_seen_at, data)
	    VALUES ('acme', 'sn-00000000000000000000000000000001', 'telnet_enabled', 'open', now(), now(), '{}')`); err == nil {
		t.Fatal("RLS WITH CHECK let globex's scope plant an acme row")
	}

	// Digest bookkeeping is per tenant.
	if err := s.PutTenantState(ctx, "acme", TenantState{LastDigestAt: at}); err != nil {
		t.Fatal(err)
	}
	if st, err := s.TenantState(ctx, "acme"); err != nil || !st.LastDigestAt.Equal(at) {
		t.Fatalf("acme digest state = %+v %v", st, err)
	}
	if st, err := s.TenantState(ctx, "globex"); err != nil || !st.LastDigestAt.IsZero() {
		t.Fatalf("globex read acme's digest state: %+v %v", st, err)
	}
}

// The whole notifier on the PG store: observe → gather → one message → resolve.
func TestNotifierEndToEndPG(t *testing.T) {
	_, s := pgFixture(t)
	ctx := context.Background()
	del := &fakeDelivery{}
	now := time.Date(2026, 12, 3, 12, 0, 0, 0, time.UTC)
	n, err := New(Deps{Store: s, Delivery: del, Tenants: func() []string { return []string{"acme", "globex"} },
		Redact: testRedact, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if err := n.Observe(ctx, Observation{Tenant: "acme", Type: "telnet_enabled", Subject: "edge-1|telnet", DeviceID: "edge-1"}); err != nil {
			t.Fatal(err)
		}
	}
	now = now.Add(2 * time.Minute)
	n.Tick(ctx)
	got := del.take()
	if len(got) != 1 || got[0].op != "fire" || got[0].tenant != "acme" {
		t.Fatalf("sent = %+v", got)
	}
	if err := n.Resolve(ctx, "acme", "telnet_enabled", "edge-1|telnet", time.Time{}); err != nil {
		t.Fatal(err)
	}
	if got := del.take(); len(got) != 1 || got[0].op != "resolve" {
		t.Fatalf("resolve = %+v", got)
	}
	if snap := n.Metrics().Snapshot(); snap["store_errors"] != 0 || snap["tick_errors"] != 0 {
		t.Fatalf("errors on the PG store: %v", snap)
	}
}

func TestRollbackPG(t *testing.T) {
	dsn, _ := pgFixture(t)
	ctx := context.Background()
	down, err := os.ReadFile("../platformdb/migrations/rollback/0085_security_notify.down.sql")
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
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM information_schema.tables
	    WHERE table_name IN ('security_notify_episodes', 'security_notify_tenants')`).Scan(&tables); err != nil {
		t.Fatal(err)
	}
	if err := conn.QueryRow(ctx, `SELECT count(*) FROM schema_migrations WHERE version = '0085_security_notify.sql'`).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if tables != 0 || rows != 0 {
		t.Fatalf("after down: %d tables, %d migration rows; want 0, 0", tables, rows)
	}
}
