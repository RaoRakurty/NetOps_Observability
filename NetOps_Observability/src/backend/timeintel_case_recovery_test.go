// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// timeintel_case_recovery_test.go — governance policy 5 through the REAL router:
// the time view's recovery is the RCA report's recovery, for the same case, and
// it is read only in the caller's tenant (CLAUDE.md §3a rule 5, on the
// org_isolation_test.go template).

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"netops/backend/ai"
	"netops/backend/internal/rca"
	"netops/backend/models"
	"netops/backend/timeintel"
)

func TestTimeViewRecoveryIsTheReportsRecovery(t *testing.T) {
	calls := &monCalls{}
	monFakeVM(t, calls)
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	fixed := time.Date(2026, 11, 12, 5, 40, 0, 0, time.UTC)
	s.rcaClock = func() time.Time { return fixed }
	owner := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (tenant, token string) {
		t.Helper()
		st, body := do(t, srv, "POST", "/api/orgs", owner, map[string]any{"name": "TV Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, body)
		}
		org := idOf(t, body)
		st, body = do(t, srv, "POST", "/api/tenants", owner, map[string]any{"name": "TV Tenant " + name, "org_id": org})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, body)
		}
		tenant = idOf(t, body)
		user := "tv-user-" + name
		st, body = do(t, srv, "POST", "/api/users", owner, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenant,
		})
		if st != 201 {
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

	type reportView struct {
		Times struct {
			FirstObserved        string `json:"first_observed"`
			RecoveredAt          string `json:"recovered_at"`
			ServiceVerified      bool   `json:"service_verified"`
			ComponentRecoveredAt string `json:"component_recovered_at"`
		} `json:"times"`
		Claims struct {
			Fault struct {
				State string `json:"state"`
			} `json:"fault"`
		} `json:"claims"`
		States struct {
			Incident      string `json:"incident"`
			Recovery      string `json:"recovery"`
			RecoveryBasis string `json:"recovery_basis"`
		} `json:"states"`
	}
	report := func(token, corr string) reportView {
		t.Helper()
		st, body := do(t, srv, "GET", "/api/correlations/"+corr+"/rca-report", token, nil)
		if st != http.StatusOK {
			t.Fatalf("rca-report %s: %d %s", corr, st, body)
		}
		var out reportView
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode rca-report: %v", err)
		}
		return out
	}
	timeView := func(token, path string) (int, timeIntelResponse, string) {
		t.Helper()
		st, body := do(t, srv, "GET", path, token, nil)
		var out timeIntelResponse
		if st == http.StatusOK {
			if err := json.Unmarshal(body, &out); err != nil {
				t.Fatalf("decode time-metrics: %v (%s)", err, body)
			}
		}
		return st, out, string(body)
	}
	stamp := func(tv timeIntelResponse, ev timeintel.EventType) (timeIntelLifecycleRow, bool) {
		for _, row := range tv.Lifecycle {
			if row.EventType == ev {
				return row, true
			}
		}
		return timeIntelLifecycleRow{}, false
	}
	same := func(name string, want string, got *time.Time) {
		t.Helper()
		switch {
		case want == "" && got == nil:
		case want == "" || got == nil:
			t.Errorf("%s: report %q, time view %v", name, want, got)
		case rca.FmtUTC(*got) != want:
			t.Errorf("%s: report %q, time view %s", name, want, rca.FmtUTC(*got))
		}
	}

	for _, who := range []struct {
		name, token, corr string
	}{{"A", aTok, monCorrA}, {"B", bTok, monCorrB}} {
		rep := report(who.token, who.corr)
		st, tv, body := timeView(who.token, "/api/correlations/"+who.corr+"/time-metrics")
		if st != http.StatusOK {
			t.Fatalf("%s: own time-metrics %d %s", who.name, st, body)
		}
		// RCA claims C4-5: the view's Fault word is the report's Fault claim.
		if tv.Fault == "" || tv.Fault != rep.Claims.Fault.State {
			t.Errorf("%s: time view fault %q, report Fault claim %q", who.name, tv.Fault, rep.Claims.Fault.State)
		}
		r := tv.Recovery
		if !r.Reconciled || r.Unavailable != "" {
			t.Fatalf("%s: recovery not reconciled: %+v", who.name, r)
		}
		// Positive: the case's link came back; the report and the view agree.
		if rep.Times.ComponentRecoveredAt == "" {
			t.Fatalf("%s: fixture must have a component recovery: %+v", who.name, rep)
		}
		if r.Incident != rep.States.Incident || r.State != rep.States.Recovery || r.Basis != rep.States.RecoveryBasis ||
			r.ServiceVerified != rep.Times.ServiceVerified {
			t.Errorf("%s: view %+v, report %+v", who.name, r, rep.States)
		}
		same(who.name+" first_observed", rep.Times.FirstObserved, r.FirstObserved)
		same(who.name+" recovered_at", rep.Times.RecoveredAt, r.RecoveredAt)
		same(who.name+" component_recovered_at", rep.Times.ComponentRecoveredAt, r.ComponentRecoveredAt)

		// The lifecycle stamps follow from it: a link recovery bounds the
		// component outage only; nothing in this case verified the service.
		comp, ok := stamp(tv, timeintel.EvComponentRecovered)
		if !ok || comp.Class != timeintel.ProvTelemetryVerified {
			t.Errorf("%s: component_recovered %+v (present %v)", who.name, comp, ok)
		}
		if _, ok := stamp(tv, timeintel.EvServiceRestored); ok {
			t.Errorf("%s: a link recovery stamped service_restored", who.name)
		}
		if _, ok := stamp(tv, timeintel.EvRecovered); ok {
			t.Errorf("%s: the engine stamped the operator family's recovered", who.name)
		}
		if lo, ok := stamp(tv, timeintel.EvLastObserved); !ok || lo.Class != timeintel.ProvInferred {
			t.Errorf("%s: a closed case without a restoration must state last_observed, inferred: %+v", who.name, lo)
		}
		for _, m := range tv.Metrics {
			switch m.Name {
			case timeintel.MetricTTRComponent:
				if !m.Complete || m.StartClass != timeintel.ProvTelemetryVerified || m.EndClass != timeintel.ProvTelemetryVerified {
					t.Errorf("%s: ttr_component %+v", who.name, m)
				}
			case timeintel.MetricTTRService, timeintel.MetricTTRRecovery:
				if m.Complete {
					t.Errorf("%s: %s completed without a service restoration: %+v", who.name, m.Name, m)
				}
			}
		}
		if tv.CalculationVersion != "ti-2" {
			t.Errorf("calculation_version %q", tv.CalculationVersion)
		}
	}

	// ── §3a: cross-tenant id → 404, byte-identical to an id that never existed ──
	stCross, _, bodyCross := timeView(aTok, "/api/correlations/"+monCorrB+"/time-metrics")
	if stCross != http.StatusNotFound {
		t.Fatalf("TENANT LEAK: org-A reading org-B's time view returned %d %s", stCross, bodyCross)
	}
	const unknown = "cccccccc-5555-4555-8555-cccccccccccc"
	stUnknown, _, bodyUnknown := timeView(aTok, "/api/correlations/"+unknown+"/time-metrics")
	if stUnknown != stCross || bodyUnknown != bodyCross {
		t.Fatalf("cross-tenant 404 (%s) differs from unknown-id 404 (%s): an existence oracle", bodyCross, bodyUnknown)
	}
	// ?as_tenant into another org is ignored for a tenant operator.
	if st, _, body := timeView(aTok, "/api/correlations/"+monCorrB+"/time-metrics?as_tenant="+bTen); st != http.StatusNotFound {
		t.Fatalf("TENANT LEAK: as_tenant widened org-A to org-B's case: %d %s", st, body)
	}
	if st, tv, body := timeView(aTok, "/api/correlations/"+monCorrA+"/time-metrics?as_tenant="+bTen); st != http.StatusOK || !tv.Recovery.Reconciled {
		t.Fatalf("as_tenant must be ignored, not break A's own read: %d %s", st, body)
	}
}

// The stored row of a restarted router still suspects a link fault. The report rules that out
// with the evidence, so the time view and Iris must not go on suspecting it.
func TestNoViewKeepsAFaultTheEvidenceRulesOut(t *testing.T) {
	calls := &monCalls{}
	monFakeVM(t, calls)
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	fixed := time.Date(2026, 11, 12, 5, 40, 0, 0, time.UTC)
	s.rcaClock = func() time.Time { return fixed }
	token := login(t, srv, "admin", "Passw0rd!2345").Token
	const ranking = `{"ranking":{"hypotheses":[{"id":"sig.ent.access.local-link-fault","title":"Local link fault",` +
		`"confidence":0.5,"coverage":0.5,"confidence_label":"suspected","satisfied":["link_state_change"],"contradicted":false,` +
		`"verdict":{"verdict_tier":"suspected","owner":"carrier"}}]}}`
	if got := rca.ClaimsFromMeta(map[string]any{"verdict_tier": "suspected", "hypotheses": ranking}).Fault.State; got != rca.FaultSuspected {
		t.Fatalf("the fixture's row must suspect a fault on its own: %q", got)
	}
	monFakeCHWith(t, map[string]string{monCorrA: "default"}, calls, ranking)

	var rep struct {
		Claims struct {
			Fault struct {
				State string `json:"state"`
			} `json:"fault"`
		} `json:"claims"`
	}
	var tv timeIntelResponse
	for path, out := range map[string]any{"rca-report": &rep, "time-metrics": &tv} {
		st, body := do(t, srv, "GET", "/api/correlations/"+monCorrA+"/"+path, token, nil)
		if st != http.StatusOK {
			t.Fatalf("%s: %d %s", path, st, body)
		}
		if err := json.Unmarshal(body, out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
	}
	// Iris names the same fault from the same evidence, and answers with the report's words.
	pr, err := aiDataSource{srv: s, ctx: t.Context(), scope: "default", claims: jwtClaims{Role: "viewer", Tenant: "default", Sub: "u"}}.
		GetProblem(t.Context(), ai.Principal{Tenant: "default"}, monCorrA)
	if err != nil {
		t.Fatal(err)
	}
	if pr.Fault != rca.FaultObserved || pr.Report == nil {
		t.Errorf("Iris: fault %q, report %+v", pr.Fault, pr.Report)
	}
	if rep.Claims.Fault.State != rca.FaultObserved || tv.Fault != rep.Claims.Fault.State {
		t.Errorf("report fault %q, time view fault %q; both must be %q", rep.Claims.Fault.State, tv.Fault, rca.FaultObserved)
	}
}
