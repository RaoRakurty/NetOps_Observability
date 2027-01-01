// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

import (
	"context"
	"netops/backend/internal/audit"
	"netops/backend/internal/platformdb"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// TestPgAuditStore exercises the Postgres audit repository end to end: per-row
// append, RLS-scoped reads (scoped tenant vs platform owner), tenant-id
// normalization, newest-first ordering, limit, keyset pagination (before), and
// the since window. Gated on DATABASE_URL_TEST (a superuser that provisions a
// non-superuser app role, so RLS actually enforces).
func TestPgAuditStore(t *testing.T) {
	adminDSN := os.Getenv("DATABASE_URL_TEST")
	if adminDSN == "" {
		t.Skip("set DATABASE_URL_TEST to run the Postgres audit test")
	}
	ctx := context.Background()
	ps, err := platformdb.NewPGStore(ctx, provisionAppRole(ctx, t, adminDSN))
	if err != nil {
		t.Fatalf("newPgStore: %v", err)
	}
	defer ps.DB().Close()
	a := audit.NewPGStore(ps.DB(), logError)

	base := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	a.Record(AuditEvent{ID: "e1", Time: base, Tenant: "acme", Method: "POST", Decision: "allow"})
	a.Record(AuditEvent{ID: "e2", Time: base.Add(1 * time.Minute), Tenant: "globex", Method: "DELETE", Decision: "deny"})
	a.Record(AuditEvent{ID: "e3", Time: base.Add(2 * time.Minute), Tenant: "acme", Method: "PUT", Decision: "allow"})
	a.Record(AuditEvent{ID: "e4", Time: base.Add(3 * time.Minute), Tenant: "Acme", Method: "PATCH", Decision: "allow"}) // mixed case

	ids := func(es []AuditEvent) []string {
		out := make([]string, len(es))
		for i, e := range es {
			out[i] = e.ID
		}
		return out
	}

	// Platform owner sees all four, newest-first.
	all, allErr := a.List("", true, auditQuery{})
	if allErr != nil {
		t.Fatalf("list: %v", allErr)
	}
	if got := ids(all); len(got) != 4 || got[0] != "e4" || got[3] != "e1" {
		t.Fatalf("platform List = %v, want [e4 e3 e2 e1]", got)
	}

	// A scoped tenant sees ONLY its own rows — and "Acme" (e4) normalizes to
	// "acme", so RLS includes it. globex's e2 must be invisible.
	acme, acmeErr := a.List("acme", false, auditQuery{})
	if acmeErr != nil {
		t.Fatalf("list: %v", acmeErr)
	}
	if got := ids(acme); len(got) != 3 {
		t.Fatalf("acme List = %v, want 3 (e4 e3 e1, incl normalized Acme)", got)
	}
	for _, e := range acme {
		if normTenant(e.Tenant) != "acme" {
			t.Errorf("AUDIT LEAK: acme scope saw tenant %q", e.Tenant)
		}
	}

	// Limit caps and preserves newest-first.
	if got := ids(listOK(t, a, "", true, auditQuery{Limit: 2})); len(got) != 2 || got[0] != "e4" || got[1] != "e3" {
		t.Errorf("limit=2 List = %v, want [e4 e3]", got)
	}

	// Keyset pagination: before e3's timestamp → strictly older (e2, e1).
	if got := ids(listOK(t, a, "", true, auditQuery{Before: base.Add(2 * time.Minute)})); len(got) != 2 || got[0] != "e2" || got[1] != "e1" {
		t.Errorf("before-cursor List = %v, want [e2 e1]", got)
	}

	// Since window (inclusive lower bound): e3, e4.
	if got := ids(listOK(t, a, "", true, auditQuery{Since: base.Add(2 * time.Minute)})); len(got) != 2 || got[0] != "e4" || got[1] != "e3" {
		t.Errorf("since-window List = %v, want [e4 e3]", got)
	}
}

// mustList unwraps List's (events, error) pair — F-73 gave the audit seam an
// error channel precisely so a failure cannot masquerade as an empty trail.
func listOK(t *testing.T, a auditRepo, tenant string, cross bool, q auditQuery) []AuditEvent {
	t.Helper()
	events, err := a.List(tenant, cross, q)
	if err != nil {
		t.Fatalf("audit list: %v", err)
	}
	return events
}

// TestPgAuditWholeTrailIsReadFromTheIndex: a platform administrator who asks for
// everything (no system=hide) is served from the newest end, whatever the size of
// the trail (tracker 566: the lab answered 503 after 10 s, even for one row).
func TestPgAuditWholeTrailIsReadFromTheIndex(t *testing.T) {
	adminDSN := os.Getenv("DATABASE_URL_TEST")
	if adminDSN == "" {
		t.Skip("set DATABASE_URL_TEST to run the Postgres audit test")
	}
	ctx := context.Background()
	ps, err := platformdb.NewPGStore(ctx, provisionAppRole(ctx, t, adminDSN))
	if err != nil {
		t.Fatalf("newPgStore: %v", err)
	}
	defer ps.DB().Close()
	// The rows of a short window may be sorted; a long one, or no window, must not be.
	for window, maySort := range map[string]bool{
		"": false,
		"WHERE ts < now() AND ts >= now() - interval '1 day'":      false,
		"WHERE ts < now() AND ts >= now() - interval '20 seconds'": true,
	} {
		var plan strings.Builder
		if err := ps.DB().WithTenant(ctx, "", true, func(tx pgx.Tx) error {
			// Over 99 % of a running stack's trail are its own deliveries.
			if _, err := tx.Exec(ctx, `INSERT INTO audit_events (id, tenant_id, ts, data)
				SELECT 'x' || g || $1, 't' || g % 3, now() - g * interval '1 second',
				       '{"path":"/api/internal/hook","decision":"allow"}' FROM generate_series(1, 20000) g`, window); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, "ANALYZE audit_events"); err != nil {
				return err
			}
			rows, err := tx.Query(ctx, "EXPLAIN SELECT data FROM audit_events "+window+" ORDER BY ts DESC, id DESC LIMIT 3")
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				var line string
				if err := rows.Scan(&line); err != nil {
					return err
				}
				plan.WriteString(line + "\n")
			}
			return rows.Err()
		}); err != nil {
			t.Fatal(err)
		}
		if p := plan.String(); !strings.Contains(p, "audit_events_ts_idx") || strings.Contains(p, "Seq Scan") || (strings.Contains(p, "Sort") && !maySort) {
			t.Errorf("%q is not served by the index:\n%s", window, p)
		}
	}
}

// TestPgAuditEntryIsStoredOnce: an entry whose first write was not confirmed is
// written again under its own id, and what is there already stays as it is.
func TestPgAuditEntryIsStoredOnce(t *testing.T) {
	adminDSN := os.Getenv("DATABASE_URL_TEST")
	if adminDSN == "" {
		t.Skip("set DATABASE_URL_TEST to run the Postgres audit test")
	}
	ctx := context.Background()
	ps, err := platformdb.NewPGStore(ctx, provisionAppRole(ctx, t, adminDSN))
	if err != nil {
		t.Fatalf("newPgStore: %v", err)
	}
	defer ps.DB().Close()
	// The commit of the first attempt succeeds, and the caller is told that it did not.
	lossy := &unconfirmedOnce{db: ps.DB()}
	a := audit.NewPGStore(lossy, nil)
	a.Record(AuditEvent{ID: "once", Tenant: "acme", Method: "PUT", Path: "/api/x"})
	wait, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if n := a.Drain(wait); n != 0 {
		t.Fatalf("%d entries given up", n)
	}
	if st := a.WriteStats(); st.AlreadyThere != 1 || st.Written != 0 || st.Lost != 0 {
		t.Errorf("stats %+v, want one entry that was there after all", st)
	}
	if got := listOK(t, a, "", true, auditQuery{}); len(got) != 1 || got[0].ID != "once" {
		t.Errorf("trail %+v, want the entry once", got)
	}
	if err := a.RecordStrict(AuditEvent{ID: "once", Tenant: "globex", Method: "DELETE"}); err == nil {
		t.Error("another entry with a used id was accepted without a word")
	}
	if got := listOK(t, a, "globex", false, auditQuery{}); len(got) != 0 {
		t.Errorf("AUDIT LEAK: globex sees %+v", got)
	}
}

type unconfirmedOnce struct {
	db   audit.DB
	done bool
}

func (u *unconfirmedOnce) WithTenant(ctx context.Context, tenant string, cross bool, fn func(pgx.Tx) error) error {
	err := u.db.WithTenant(ctx, tenant, cross, fn)
	if err == nil && !u.done {
		u.done = true
		return context.DeadlineExceeded
	}
	return err
}
