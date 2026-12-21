// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// timeintel_expired_recovery_test.go — TRACKER 555 through the REAL router:
// once a case's later evidence is past netops.corr_signals' retention, the time
// view never presents that silence as "no recovery". It shows the answer
// reconciled while the evidence was kept, read only in the caller's own tenant
// (CLAUDE.md §3a, on the org_isolation_test.go template), and otherwise says
// the evidence expired.

import (
	"context"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"netops/backend/models"
	"netops/backend/timeintel"
)

func TestTimeViewShowsTheStoredRecoveryOnceEvidenceExpired(t *testing.T) {
	calls := &monCalls{}
	monFakeVM(t, calls)
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	rs := timeintel.NewMemRecoveryStore()
	s.incidentRecovery = rs
	fixed := time.Date(2026, 11, 12, 5, 40, 0, 0, time.UTC) // monFakeCH: window ends 04:55
	aged := fixed.AddDate(0, 0, 40)                         // past the 30-day retention
	owner := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (tenant, token string) {
		t.Helper()
		st, body := do(t, srv, "POST", "/api/orgs", owner, map[string]any{"name": "Exp Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, body)
		}
		st, body = do(t, srv, "POST", "/api/tenants", owner, map[string]any{"name": "Exp Tenant " + name, "org_id": idOf(t, body)})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, body)
		}
		tenant = idOf(t, body)
		user := "exp-user-" + name
		if st, body = do(t, srv, "POST", "/api/users", owner, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenant,
		}); st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, body)
		}
		return tenant, login(t, srv, user, "Passw0rd!2345").Token
	}
	aTen, aTok := mk("A")
	bTen, bTok := mk("B")
	for _, d := range []models.Device{
		{ID: "a-rtr", Name: "core-rtr-1", Address: "10.1.0.1", TenantID: aTen, Source: "snmp", LastSeen: fixed},
		{ID: "b-rtr", Name: "core-rtr-1", Address: "10.2.0.1", TenantID: bTen, Source: "snmp", LastSeen: fixed},
	} {
		if err := s.discovery.Upsert(d); err != nil {
			t.Fatalf("upsert %s: %v", d.ID, err)
		}
	}
	monFakeCH(t, map[string]string{monCorrA: aTen, monCorrB: bTen}, calls)
	ctx := context.Background()
	// seed stores a reconciled answer for (tenant, case) at a case version,
	// with a recovery time the slice alone does not give (04:58, after the window).
	storedAt := time.Date(2026, 11, 12, 4, 58, 0, 0, time.UTC)
	// Each version has its own write time: a re-persist moves CaseWritten.
	seed := func(tenant, id string, version int64) {
		t.Helper()
		if _, err := rs.MarkPending(ctx, []timeintel.PendingRecovery{{TenantID: tenant, CorrelationID: id, CaseVersion: version,
			CaseWritten: fixed.Add(time.Duration(version) * time.Minute), CaseState: "closed", WindowEnd: time.Date(2026, 11, 12, 4, 55, 0, 0, time.UTC)}}, timeintel.ReconVersion); err != nil {
			t.Fatal(err)
		}
		key := timeintel.RecoveryKey{TenantID: timeintel.NormTenant(tenant), CorrelationID: id}
		got, err := rs.GetMany(ctx, tenant, false, []timeintel.RecoveryKey{key}, timeintel.ReconVersion)
		if err != nil {
			t.Fatal(err)
		}
		r := got[key]
		r.Outcome, r.ReconciledAt = timeintel.OutcomeReconciled, fixed.Add(2*time.Hour)
		r.FirstObserved, r.RecoveredAt, r.ComponentRecoveredAt = time.Date(2026, 11, 12, 4, 50, 0, 0, time.UTC), storedAt, storedAt
		r.IncidentState, r.RecoveryState, r.RecoveryBasis = "recovered", "component_only", "stored basis"
		r.ComponentState, r.ServiceState = "explicitly_confirmed", "not_observed"
		if ok, err := rs.Save(ctx, r); !ok || err != nil {
			t.Fatalf("seed %s/%s: %v %v", tenant, id, ok, err)
		}
	}
	view := func(token, corr string) timeIntelRecovery {
		t.Helper()
		st, body := do(t, srv, "GET", "/api/correlations/"+corr+"/time-metrics", token, nil)
		var out timeIntelResponse
		if st != http.StatusOK || json.Unmarshal(body, &out) != nil {
			t.Fatalf("time-metrics %s: %d %s", corr, st, body)
		}
		return out.Recovery
	}

	// 1) Inside retention the live read decides; nothing says expired.
	s.rcaClock = func() time.Time { return fixed }
	if r := view(aTok, monCorrA); r.LaterExpired || r.FromStore {
		t.Fatalf("in retention: %+v", r)
	}

	// 2) Expired, nothing stored: said, and never the stored path.
	s.rcaClock = func() time.Time { return aged }
	if r := view(aTok, monCorrA); !r.LaterExpired || r.FromStore || !r.Reconciled {
		t.Fatalf("expired without a stored answer: %+v", r)
	}

	// 3) §3a: B's stored answer for A's case id, and A's answer for another
	// version, are never A's view.
	seed(bTen, monCorrA, 2)
	seed(aTen, monCorrA, 1) // monFakeCH serves version 2
	if r := view(aTok, monCorrA); r.FromStore {
		t.Fatalf("TENANT/VERSION LEAK: A's view used a stored answer that is not its own: %+v", r)
	}

	// 4) Expired, A's own answer for this version: shown, dated, and marked.
	seed(aTen, monCorrA, 2)
	r := view(aTok, monCorrA)
	if !r.FromStore || !r.LaterExpired || r.RecoveredAt == nil || !r.RecoveredAt.Equal(storedAt) ||
		r.Basis != "stored basis" || r.ReconciledAt == nil || !r.ReconciledAt.Equal(fixed.Add(2*time.Hour)) {
		t.Fatalf("A's own stored answer not shown: %+v", r)
	}
	// …and B, reading its own case, still never sees A's.
	if rb := view(bTok, monCorrB); rb.FromStore {
		t.Fatalf("B's view used a stored answer for a case it has none for: %+v", rb)
	}
	// Cross-tenant by id stays 404.
	if st, _ := do(t, srv, "GET", "/api/correlations/"+monCorrA+"/time-metrics", bTok, nil); st != http.StatusNotFound {
		t.Fatalf("B read A's time view: %d", st)
	}
}
