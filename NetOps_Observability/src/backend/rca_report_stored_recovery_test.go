// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// rca_report_stored_recovery_test.go — TRACKER 555 through the REAL router:
// past the later-evidence edge, the RCA report states the recovery reconciled
// while that evidence was kept, read only from the caller's own tenant and only
// for the case version shown (CLAUDE.md §3a, on the org_isolation_test.go
// template). The time view's sibling is timeintel_expired_recovery_test.go.

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/rca"
	"netops/backend/models"
	"netops/backend/timeintel"
)

// storedRecFakeCH answers each object's slice only to a scope that reaches its
// owner. Unlike monFakeCH, the slice holds the fault and no recovery, so only
// the evidence after the window could show one.
func storedRecFakeCH(t *testing.T, owners map[string]string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sql := string(b)
		scope := r.URL.Query().Get("tenant_scope")
		w.Header().Set("Content-Type", "application/json")
		rows := func(rs []map[string]any) {
			out, _ := json.Marshal(rs)
			_, _ = w.Write([]byte(`{"meta":[],"data":` + string(out) + `,"rows":` + intToString(len(rs)) + `}`))
		}
		for id, owner := range owners {
			if !strings.Contains(sql, id) || (scope != owner && scope != "__all__") {
				continue
			}
			trig := "11111111-1111-4111-8111-" + id[24:]
			switch {
			case strings.Contains(sql, "FROM netops.corr_objects"):
				rows([]map[string]any{{
					"version": "2", "tenant_id": owner, "state": "closed", "merged_into": "",
					"window_start": "2026-11-12T04:50:00Z", "window_end": "2026-11-12T04:55:00Z",
					"trigger_signal": trig, "verdict_tier": "suspected", "top_hypothesis": "sig.ent.access.local-link-fault",
					"top_confidence": "0.5", "evidence_missing": "[]", "hypotheses": "{}",
					"affected": `{"devices":["core-rtr-1"]}`, "layer_coverage": "{}", "app_impact": "{}", "attribution": "{}",
				}})
			case strings.Contains(sql, "max(archived_version)"):
				rows([]map[string]any{{"av": "1"}})
			case strings.Contains(sql, "FROM netops.corr_signals_archive"):
				rows([]map[string]any{topoCtxSig(trig, "interface", "core-rtr-1:Gi1", "link_state_change", "crit", "core-rtr-1")})
			default:
				rows(nil)
			}
			return
		}
		rows(nil)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CLICKHOUSE_URL", srv.URL)
	t.Setenv("CLICKHOUSE_PASSWORD", "")
}

func TestRcaReportStoredRecoveryIsolation(t *testing.T) {
	monFakeVM(t, &monCalls{})
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	rs := timeintel.NewMemRecoveryStore()
	s.incidentRecovery = rs
	fixed := time.Date(2026, 11, 12, 5, 40, 0, 0, time.UTC) // the window ends 04:55
	aged := fixed.AddDate(0, 0, 40)                         // past the 30-day retention
	owner := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (tenant, token string) {
		t.Helper()
		st, body := do(t, srv, "POST", "/api/orgs", owner, map[string]any{"name": "Stored Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, body)
		}
		st, body = do(t, srv, "POST", "/api/tenants", owner, map[string]any{"name": "Stored Tenant " + name, "org_id": idOf(t, body)})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, body)
		}
		tenant = idOf(t, body)
		user := "stored-user-" + name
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
	storedRecFakeCH(t, map[string]string{monCorrA: aTen, monCorrB: bTen})
	ctx := context.Background()
	reconciledAt := fixed.Add(2 * time.Hour)
	storedAt := time.Date(2026, 11, 12, 4, 58, 0, 0, time.UTC) // after the window: the slice alone does not show it
	seed := func(tenant, id string, version int64) {
		t.Helper()
		if _, err := rs.MarkPending(ctx, []timeintel.PendingRecovery{{TenantID: tenant, CorrelationID: id, CaseVersion: version,
			CaseWritten: fixed.Add(time.Duration(version) * time.Minute), CaseState: "closed",
			WindowEnd: time.Date(2026, 11, 12, 4, 55, 0, 0, time.UTC)}}, timeintel.ReconVersion); err != nil {
			t.Fatal(err)
		}
		key := timeintel.RecoveryKey{TenantID: timeintel.NormTenant(tenant), CorrelationID: id}
		got, err := rs.GetMany(ctx, tenant, false, []timeintel.RecoveryKey{key}, timeintel.ReconVersion)
		if err != nil {
			t.Fatal(err)
		}
		r := got[key]
		r.Outcome, r.ReconciledAt = timeintel.OutcomeReconciled, reconciledAt
		r.FirstObserved, r.RecoveredAt = time.Date(2026, 11, 12, 4, 51, 0, 0, time.UTC), storedAt
		r.IncidentState, r.RecoveryState, r.RecoveryBasis = "recovered", "explicitly_confirmed", "stored basis"
		r.ComponentState, r.ComponentRecoveredAt, r.ServiceState = "explicitly_confirmed", storedAt, "not_observed"
		if ok, err := rs.Save(ctx, r); !ok || err != nil {
			t.Fatalf("seed %s/%s: %v %v", tenant, id, ok, err)
		}
	}
	type states struct {
		Recovery       string                       `json:"recovery"`
		RecoveryBasis  string                       `json:"recovery_basis"`
		RecoveryStored *rca.StoredRecoveryStatement `json:"recovery_stored"`
	}
	report := func(token, corr, query string) (int, states, string) {
		t.Helper()
		st, body := do(t, srv, "GET", "/api/correlations/"+corr+"/rca-report"+query, token, nil)
		var out struct {
			States states `json:"states"`
		}
		if st == http.StatusOK {
			if err := json.Unmarshal(body, &out); err != nil {
				t.Fatalf("decode: %v", err)
			}
		}
		return st, out.States, string(body)
	}

	// 1) Inside retention the kept evidence decides, even with an answer stored.
	seed(aTen, monCorrA, 2)
	s.rcaClock = func() time.Time { return fixed }
	if st, got, body := report(aTok, monCorrA, ""); st != 200 || got.RecoveryStored != nil || strings.Contains(body, "recovery_stored") {
		t.Fatalf("in retention: %d %+v", st, got)
	}

	// 2) Expired, A's own answer for this version: stated, dated, attributed —
	// and the assessment is still the report's own.
	s.rcaClock = func() time.Time { return aged }
	st, got, _ := report(aTok, monCorrA, "")
	if st != 200 || got.RecoveryStored == nil || got.RecoveryStored.RecoveredAt != "2026-11-12 04:58:00 UTC" ||
		got.RecoveryStored.ReconciledAt != rca.FmtUTC(reconciledAt) ||
		got.RecoveryStored.RecoveredClass != string(timeintel.ProvTelemetryVerified) ||
		!strings.Contains(got.RecoveryBasis, "While they were kept, Correlix reconciled this case on "+rca.FmtUTC(reconciledAt)) {
		t.Fatalf("A's own stored answer not stated: %d %+v", st, got)
	}
	if got.Recovery == "explicitly_confirmed" {
		t.Fatalf("the stored answer became the report's assessment: %+v", got)
	}

	// 3) as_tenant into B's org is ignored: still A's case, A's answer.
	if st, viaB, _ := report(aTok, monCorrA, "?as_tenant="+bTen); st != 200 || viaB.RecoveryStored == nil {
		t.Fatalf("as_tenant walk changed A's report: %d %+v", st, viaB)
	}

	// 4) B: A's case by id is 404; B's own case has no answer of its own, and
	// an answer stored under B for A's id, or under A for B's id, is never shown.
	if st, _, body := report(bTok, monCorrA, ""); st != http.StatusNotFound || strings.Contains(body, "reconciled this case") {
		t.Fatalf("CROSS-TENANT: B read A's report: %d %s", st, body)
	}
	seed(bTen, monCorrA, 2)
	seed(aTen, monCorrB, 2)
	if st, bOwn, _ := report(bTok, monCorrB, ""); st != 200 || bOwn.RecoveryStored != nil ||
		!strings.Contains(bOwn.RecoveryBasis, "no longer kept") {
		t.Fatalf("TENANT LEAK: B's report used an answer that is not its own: %d %+v", st, bOwn)
	}

	// 5) An answer for another version of the case is not this report's.
	rs2 := timeintel.NewMemRecoveryStore()
	s.incidentRecovery = rs2
	rs = rs2
	seed(aTen, monCorrA, 1) // the store serves version 2
	if st, got, _ := report(aTok, monCorrA, ""); st != 200 || got.RecoveryStored != nil {
		t.Fatalf("VERSION: another version's answer was stated: %d %+v", st, got)
	}
}
