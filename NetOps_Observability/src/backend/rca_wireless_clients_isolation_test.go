// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// rca_wireless_clients_isolation_test.go — CLAUDE.md §3a rule 5 for governance
// policy 6 W2/W5: the RCA report's "Wireless clients affected" measure reads the
// `counts` column of the caller's OWN object. Proven here:
//   - own-only: A's report states A's client count, never B's;
//   - the object read selects the `counts` column;
//   - cross-tenant report → 404; ?as_tenant into another org is ignored, so no
//     count of B's is ever served to A;
//   - a case with no client failure reads "not measured", never 0.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	wcCorrA = "aaaaaaaa-5555-4555-8555-aaaaaaaaaaaa"
	wcCorrB = "bbbbbbbb-6666-4666-8666-bbbbbbbbbbbb"
	wcCorrC = "cccccccc-7777-4777-8777-cccccccccccc"
)

func wcFakeCH(t *testing.T, owners map[string]string, counts map[string]string) *[]string {
	t.Helper()
	var mu sync.Mutex
	var objSQL []string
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
			sigID := "11111111-1111-4111-8111-" + id[24:]
			switch {
			case strings.Contains(sql, "FROM netops.corr_objects"):
				mu.Lock()
				objSQL = append(objSQL, sql)
				mu.Unlock()
				row := map[string]any{
					"version": "2", "tenant_id": owner, "state": "open", "merged_into": "",
					"window_start": "2026-12-22T04:50:00Z", "window_end": "2026-12-22T04:55:00Z",
					"trigger_signal": sigID, "verdict_tier": "suspected", "top_hypothesis": "sig.ent.wireless.onboarding-auth",
					"top_confidence": "0.6", "evidence_missing": "[]", "hypotheses": `{"ranking":{"hypotheses":[]}}`,
					"affected": "{}", "layer_coverage": "{}", "app_impact": "{}", "attribution": "{}",
				}
				if c, ok := counts[id]; ok {
					row["counts"] = c
				}
				rows([]map[string]any{row})
			case strings.Contains(sql, "max(archived_version)"):
				rows([]map[string]any{{"av": "1"}})
			case strings.Contains(sql, "FROM netops.corr_signals_archive"):
				rows([]map[string]any{topoCtxSig(sigID, "wireless_session", "wcl-"+owner+":e1",
					"wireless_onboarding_auth_failure", "high", "wlc-"+owner)})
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
	return &objSQL
}

type wcMeasure struct {
	Measure string   `json:"measure"`
	Status  string   `json:"status"`
	Value   *float64 `json:"value"`
	Basis   string   `json:"basis"`
}

func TestRCAWirelessClientsIsolation(t *testing.T) {
	t.Setenv("VICTORIA_URL", "http://127.0.0.1:1")
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	fixed := time.Date(2026, 12, 22, 5, 0, 0, 0, time.UTC)
	s.rcaClock = func() time.Time { return fixed }
	owner := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (tenant, token string) {
		st, body := do(t, srv, "POST", "/api/orgs", owner, map[string]any{"name": "Wc Org " + name})
		if st != 201 {
			t.Fatalf("org %s: %d %s", name, st, body)
		}
		org := idOf(t, body)
		st, body = do(t, srv, "POST", "/api/tenants", owner, map[string]any{"name": "Wc Tenant " + name, "org_id": org})
		if st != 201 {
			t.Fatalf("tenant %s: %d %s", name, st, body)
		}
		tenant = idOf(t, body)
		user := "wc-user-" + name
		st, body = do(t, srv, "POST", "/api/users", owner, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenant})
		if st != 201 {
			t.Fatalf("user %s: %d %s", name, st, body)
		}
		return tenant, login(t, srv, user, "Passw0rd!2345").Token
	}
	aTen, aTok := mk("A")
	bTen, bTok := mk("B")
	objSQL := wcFakeCH(t, map[string]string{wcCorrA: aTen, wcCorrB: bTen, wcCorrC: aTen}, map[string]string{
		wcCorrA: `{"rev":1,"wireless_clients_confirmed":3}`,
		wcCorrB: `{"rev":1,"wireless_clients_confirmed":41,"wireless_sessions_unattributed":5}`,
		// wcCorrC: no counts column value — not measured.
	})

	measure := func(token, corr, asTenant string) (int, *wcMeasure, string) {
		path := "/api/correlations/" + corr + "/rca-report"
		if asTenant != "" {
			path += "?as_tenant=" + asTenant
		}
		st, body := do(t, srv, "GET", path, token, nil)
		if st != http.StatusOK {
			return st, nil, string(body)
		}
		var out struct {
			ImpactProvenance struct {
				Measures []wcMeasure `json:"measures"`
			} `json:"impact_provenance"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode %s: %v", path, err)
		}
		for i := range out.ImpactProvenance.Measures {
			if out.ImpactProvenance.Measures[i].Measure == "wireless_clients" {
				return st, &out.ImpactProvenance.Measures[i], string(body)
			}
		}
		t.Fatalf("no wireless_clients measure: %s", body)
		return st, nil, ""
	}

	// 1) own-only: A's count, read from the counts column of A's own object.
	st, m, raw := measure(aTok, wcCorrA, "")
	if st != http.StatusOK || m.Status != "measured" || m.Value == nil || *m.Value != 3 {
		t.Fatalf("A's own count: %d %+v", st, m)
	}
	if strings.Contains(raw, "41 identified") || strings.Contains(raw, "5 failed sessions") || strings.Contains(raw, bTen) {
		t.Fatalf("LEAK: B's count in A's report: %s", m.Basis)
	}
	if q := *objSQL; len(q) == 0 || !strings.Contains(q[0], "attribution, counts") {
		t.Fatalf("the object read does not select the counts column: %v", q)
	}
	// 2) missing: no counts → not measured, never 0.
	if st, m, _ := measure(aTok, wcCorrC, ""); st != http.StatusOK || m.Status != "not_measured" || m.Value != nil {
		t.Fatalf("missing counts: %d %+v", st, m)
	}
	// 3) cross-tenant: B reading A's case is a 404.
	if st, _, raw := measure(bTok, wcCorrA, ""); st != http.StatusNotFound {
		t.Fatalf("B read A's report: %d %s", st, raw)
	}
	// 4) as_tenant into another org is ignored: A cannot reach B's count.
	if st, _, raw := measure(aTok, wcCorrB, bTen); st != http.StatusNotFound {
		t.Fatalf("A ?as_tenant=B read B's report: %d %s", st, raw)
	}
	// B's own report states B's own count.
	if st, m, _ := measure(bTok, wcCorrB, ""); st != http.StatusOK || m.Value == nil || *m.Value != 41 {
		t.Fatalf("B's own count: %d %+v", st, m)
	}
}
