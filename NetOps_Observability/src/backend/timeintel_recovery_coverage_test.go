// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// timeintel_recovery_coverage_test.go — governance policy 5, P5-3 PR 3: every
// snapshot carries the one reason its service restoration was or was not
// measured, and the reliability rollups, owner domains and trend buckets count
// coverage from the caller's own cases only (CLAUDE.md §3a).

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"netops/backend/timeintel"
)

func TestTimeIntelFoldStoresTheRecoveryReason(t *testing.T) {
	useTimeIntelKV(t)
	ctx := context.Background()
	now := time.Now().UTC()
	old := now.Add(-72 * time.Hour).Truncate(time.Millisecond)
	recent := now.Add(-2 * time.Hour).Truncate(time.Millisecond)
	const (
		verified = "71111111-1111-4111-8111-111111111111"
		queued   = "72222222-2222-4222-8222-222222222222"
		fresh    = "73333333-3333-4333-8333-333333333333"
		expired  = "74444444-4444-4444-8444-444444444444"
		open     = "75555555-5555-4555-8555-555555555555"
		merged   = "76666666-6666-4666-8666-666666666666"
	)
	newSynthCH(t, []synthCorr{
		{tenant: "acme", id: verified, version: 1, created: old, state: "closed", windowEnd: old.Add(20 * time.Minute)},
		{tenant: "acme", id: queued, version: 1, created: old.Add(time.Minute), state: "closed", windowEnd: old.Add(20 * time.Minute)},
		{tenant: "acme", id: fresh, version: 1, created: recent, state: "closed", windowEnd: recent.Add(10 * time.Minute)},
		{tenant: "acme", id: expired, version: 1, created: old.Add(2 * time.Minute), state: "closed", windowEnd: old.Add(20 * time.Minute)},
		{tenant: "acme", id: open, version: 1, created: recent.Add(time.Minute), state: "open"},
		{tenant: "acme", id: merged, version: 1, created: recent.Add(2 * time.Minute), state: "merged", windowEnd: recent.Add(5 * time.Minute)},
	})
	m, rs := timeintel.NewMemMetricsStore(), timeintel.NewMemRecoveryStore()
	s := &server{incidentTimeMetrics: m, incidentRecovery: rs}
	if _, err := s.backfillIncidentTimeMetrics(ctx, timeIntelBackfillLookback); err != nil {
		t.Fatal(err)
	}
	// Answer two of them as the reconcile phase would.
	answer := func(id string, mut func(*timeintel.StoredRecovery)) {
		r := storedOf(t, rs, "acme", id)
		r.ReconciledAt = now
		mut(&r)
		if ok, err := rs.Save(ctx, r); err != nil || !ok {
			t.Fatalf("save %s: %v %v", id, ok, err)
		}
	}
	answer(verified, func(r *timeintel.StoredRecovery) {
		r.Outcome, r.FirstObserved, r.RecoveredAt, r.ServiceVerified = timeintel.OutcomeReconciled, old.Add(time.Minute), old.Add(9*time.Minute), true
	})
	answer(expired, func(r *timeintel.StoredRecovery) {
		r.Outcome, r.ExpiredReason = timeintel.OutcomeEvidenceExpired, timeintel.ExpiredArchiveGone
	})
	var keys []timeIntelBackfillKey
	for _, k := range []struct {
		id string
		at time.Time
	}{{verified, old}, {expired, old.Add(2 * time.Minute)}} {
		keys = append(keys, timeIntelBackfillKey{TenantID: "acme", CorrelationID: k.id, Version: 1, CreatedAt: k.at})
	}
	if err := refold(t, s, keys...); err != nil {
		t.Fatal(err)
	}
	want := map[string]timeintel.RecoveryReason{
		verified: timeintel.RecoveryMeasured, queued: timeintel.RecoveryNotReconciled, fresh: timeintel.RecoveryNotFinal,
		expired: timeintel.RecoveryEvidenceExpired, open: timeintel.RecoveryOpen, merged: timeintel.RecoveryMerged,
	}
	for id, w := range want {
		if got := timeintel.RecoveryReason(snapshotOf(t, m, "acme", id).RecoveryReason); got != w {
			t.Errorf("%s: reason %q, want %q", id, got, w)
		}
	}
	rows, err := m.List(ctx, "acme", false, 50)
	if err != nil {
		t.Fatal(err)
	}
	c := timeintel.Rollup(timeintel.SummariesFromSnapshots(rows, timeintel.Filters{}, true)).RecoveryCoverage
	if c.Eligible != 6 || c.Measured != 1 || c.Excluded[timeintel.RecoveryNotFinal] != 1 || c.Excluded[timeintel.RecoveryEvidenceExpired] != 1 {
		t.Fatalf("coverage %+v", c)
	}
}

func TestRecoveryCoverageCrossOrgIsolation(t *testing.T) {
	srv, s := newTestServerState(t)
	store := timeintel.NewMemMetricsStore()
	s.incidentTimeMetrics = store
	admin := login(t, srv, "admin", "Passw0rd!2345").Token
	fix := map[string]*orgFixture{}
	for _, name := range []string{"A", "B"} {
		st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Cov Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, b)
		}
		orgID := idOf(t, b)
		st, b = do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Cov Tenant " + name, "org_id": orgID})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, b)
		}
		tenantID := idOf(t, b)
		user := "cov-user-" + name
		st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenantID,
		})
		if st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, b)
		}
		fix[name] = &orgFixture{orgID: orgID, tenantID: tenantID, user: user, token: login(t, srv, user, "Passw0rd!2345").Token}
	}
	a, b := fix["A"], fix["B"]
	now := time.Now().UTC()
	snap := func(tenant, id string, reason timeintel.RecoveryReason, svcMs int64) {
		t.Helper()
		row := timeintel.MetricRow{
			TenantID: tenant, CorrelationID: id, CalcVersion: timeIntelCalcVersion,
			OccurredAt: now.Add(-3 * time.Hour), CalculatedAt: now, State: "closed", Owner: "isp",
			Group: map[string]string{"device": "wan-" + id}, RecoveryReason: string(reason),
		}
		if svcMs > 0 {
			row.Metrics = []timeintel.TimeMetric{{Name: timeintel.MetricTTRService, Complete: true, DurationMs: svcMs,
				StartEvent: timeintel.EvFirstObserved, EndEvent: timeintel.EvServiceRestored,
				EndSource: timeintel.SrcObserved, EndClass: timeintel.ProvTelemetryVerified}}
		}
		if err := store.Upsert(context.Background(), row); err != nil {
			t.Fatal(err)
		}
	}
	// A: one measured (5 min), one not verified. B: two measured (1 h), one expired.
	snap(a.tenantID, "cov-a-1", timeintel.RecoveryMeasured, 300_000)
	snap(a.tenantID, "cov-a-2", timeintel.RecoveryNotVerified, 0)
	snap(b.tenantID, "cov-b-1", timeintel.RecoveryMeasured, 3_600_000)
	snap(b.tenantID, "cov-b-2", timeintel.RecoveryMeasured, 3_600_000)
	snap(b.tenantID, "cov-b-3", timeintel.RecoveryEvidenceExpired, 0)

	type cov struct {
		Eligible int            `json:"eligible"`
		Measured int            `json:"measured"`
		Excluded map[string]int `json:"excluded"`
	}
	read := func(token, path string, out any) {
		t.Helper()
		st, body := do(t, srv, "GET", path, token, nil)
		if st != http.StatusOK {
			t.Fatalf("%s: %d %s", path, st, body)
		}
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}
	for _, c := range []struct {
		who               *orgFixture
		other             *orgFixture
		eligible, measure int
		p90               int64
		excluded          string
	}{{a, b, 2, 1, 300_000, "not_verified"}, {b, a, 3, 2, 3_600_000, "evidence_expired"}} {
		// as_tenant naming the other org is ignored for a tenant-bound caller.
		for _, q := range []string{"", "&as_tenant=" + c.other.tenantID} {
			var roll struct {
				Rollup struct {
					Coverage cov `json:"recovery_coverage"`
				} `json:"rollup"`
				Domains []struct {
					Domain   string `json:"domain"`
					SvcP90   int64  `json:"service_recovery_p90_ms"`
					Coverage cov    `json:"recovery_coverage"`
				} `json:"by_owner_domain"`
			}
			read(c.who.token, "/api/reliability/rollups?since=2592000"+q, &roll)
			got := roll.Rollup.Coverage
			if got.Eligible != c.eligible || got.Measured != c.measure || got.Excluded[c.excluded] != 1 || len(got.Excluded) != 1 {
				t.Fatalf("TENANT LEAK or miscount (%s%s): coverage %+v", c.who.user, q, got)
			}
			if len(roll.Domains) != 1 || roll.Domains[0].SvcP90 != c.p90 || roll.Domains[0].Coverage.Eligible != c.eligible {
				t.Fatalf("TENANT LEAK or miscount (%s%s): domains %+v", c.who.user, q, roll.Domains)
			}
			var tr struct {
				Buckets []struct {
					Coverage cov `json:"recovery_coverage"`
				} `json:"buckets"`
			}
			read(c.who.token, "/api/reliability/trends?since=2592000"+q, &tr)
			sum := 0
			for _, bk := range tr.Buckets {
				sum += bk.Coverage.Eligible
			}
			if sum != c.eligible {
				t.Fatalf("TENANT LEAK or miscount (%s%s): trend buckets cover %d cases, want %d", c.who.user, q, sum, c.eligible)
			}
		}
	}
}
