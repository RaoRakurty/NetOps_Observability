// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// correlations_fault_claim_test.go — RCA claims C4-3 (owner governance policies
// 2 and 4): the case list states each case's Fault claim, fail-closed, from the
// narrow projection, and the counts beside the tier counts name confirmed
// FAULTS. Includes the §3a isolation test for the list (none existed for
// handleCorrelations before this change).

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"netops/backend/internal/rca"
)

// corrFakeCHRows is corrFakeCH that answers every query with `data`.
func corrFakeCHRows(t *testing.T, data string) (sqls *[]string, scopes *[]string) {
	t.Helper()
	var gotSQL, gotScope []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		gotSQL = append(gotSQL, string(b))
		gotScope = append(gotScope, r.URL.Query().Get("tenant_scope"))
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"meta":[],"data":` + data + `,"rows":0}`))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CLICKHOUSE_URL", srv.URL)
	t.Setenv("CLICKHOUSE_PASSWORD", "")
	return &gotSQL, &gotScope
}

func TestCorrelationsListStatesTheFaultClaimFailClosed(t *testing.T) {
	rows := `[
	 {"correlation_id":"a","verdict_tier":"confirmed","fault_claim":"confirmed"},
	 {"correlation_id":"b","verdict_tier":"confirmed","fault_claim":""},
	 {"correlation_id":"c","verdict_tier":"confirmed","fault_claim":"suspected"},
	 {"correlation_id":"d","verdict_tier":"suspected","fault_claim":"confirmed"},
	 {"correlation_id":"e","verdict_tier":"undetermined","fault_claim":""},
	 {"correlation_id":"f","verdict_tier":"confirmed"},
	 {"correlation_id":"g","verdict_tier":"confirmed","fault_claim":"certain"}
	]`
	want := map[string]string{
		"a": rca.FaultConfirmed, // positive: tier and recorded claim agree
		"b": rca.FaultSuspected, // missing: a pre-C4 row is never a confirmed fault
		"c": rca.FaultSuspected, // the floor-carried tier, recorded without a pair
		"d": rca.FaultSuspected, // contradictory: a recorded value never lifts the tier
		"e": rca.FaultObserved,
		"f": rca.FaultSuspected, // the column absent altogether
		"g": rca.FaultSuspected, // an unknown recorded value is not recorded
	}
	sqls, _ := corrFakeCHRows(t, rows)
	s := corrTestServer(t)
	w := httptest.NewRecorder()
	s.handleCorrelations(w, req(http.MethodGet, "/api/correlations", "", acme()))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
	}
	if !strings.Contains((*sqls)[0], "c.fault_claim                AS fault_claim") {
		t.Fatalf("the list does not read the recorded claim from corr_current:\n%s", (*sqls)[0])
	}
	var body struct {
		Data []map[string]any `json:"data"`
	}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatal(err)
	}
	if len(body.Data) != len(want) {
		t.Fatalf("%d rows, want %d", len(body.Data), len(want))
	}
	for _, row := range body.Data {
		id := row["correlation_id"].(string)
		if row["fault"] != want[id] {
			t.Errorf("row %s: fault %v, want %s", id, row["fault"], want[id])
		}
		if _, raw := row["fault_claim"]; raw {
			t.Errorf("row %s serves the raw recorded claim; only `fault` may be worded", id)
		}
	}
}

func TestCorrelationCountsNameConfirmedFaults(t *testing.T) {
	for name, call := range map[string]func(s *server, w *httptest.ResponseRecorder){
		"stats": func(s *server, w *httptest.ResponseRecorder) {
			s.handleCorrelationStats(w, req(http.MethodGet, "/api/correlations/stats", "", acme()))
		},
		"summary": func(s *server, w *httptest.ResponseRecorder) {
			s.handleCorrelationsSummary(w, req(http.MethodGet, "/api/correlations/summary", "", acme()))
		},
	} {
		t.Run(name, func(t *testing.T) {
			sqls, scopes := corrFakeCHRows(t, `[{"open":"4","open_confirmed":"3","open_confirmed_fault":"1",
				"total_window":"10","confirmed_window":"5","confirmed_fault_window":"2",
				"total":"10","confirmed":"5","confirmed_fault":"2",
				"open_suspected_fault":"2","suspected_fault":"6","observed_fault":"2"}]`)
			s := corrTestServer(t)
			w := httptest.NewRecorder()
			call(s, w)
			if w.Code != http.StatusOK {
				t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
			}
			if len(*scopes) != 1 || (*scopes)[0] != "acme" {
				t.Fatalf("TENANT LEAK: %s ran at %v, want [acme]", name, *scopes)
			}
			for _, want := range []string{corrConfirmedFaultCond, corrFaultExpr + " = 'suspected'"} {
				if !strings.Contains((*sqls)[0], want) {
					t.Fatalf("%s does not count by the Fault claim expression %q:\n%s", name, want, (*sqls)[0])
				}
			}
			if !strings.Contains((*sqls)[0], corrConfirmedFaultCond) {
				t.Fatalf("%s does not count confirmed faults by tier AND recorded claim:\n%s", name, (*sqls)[0])
			}
			var body map[string]any
			if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
				t.Fatal(err)
			}
			switch name {
			case "stats":
				if body["open_suspected_fault"] != float64(2) {
					t.Errorf("stats: open_suspected_fault not served: %v", body)
				}
				if body["open_confirmed"] != float64(3) || body["open_confirmed_fault"] != float64(1) {
					t.Errorf("stats: tier count and fault count must both be served apart: %v", body)
				}
				if body["confirmed_fault_7d_pct"] != float64(20) || body["confirmed_7d_pct"] != float64(50) {
					t.Errorf("stats percentages: %v", body)
				}
			case "summary":
				if body["suspected_fault"] != float64(6) || body["observed_fault"] != float64(2) {
					t.Errorf("summary: per-claim fault counts not served: %v", body)
				}
				if body["confirmed"] != float64(5) || body["confirmed_fault"] != float64(2) {
					t.Errorf("summary: tier count and fault count must both be served apart: %v", body)
				}
			}
		})
	}
}

func TestCorrelationsListFaultFilter(t *testing.T) {
	for _, f := range []string{rca.FaultObserved, rca.FaultSuspected, rca.FaultConfirmed, "confirmed%20"} {
		sqls, _ := corrFakeCHRows(t, `[]`)
		s := corrTestServer(t)
		w := httptest.NewRecorder()
		s.handleCorrelations(w, req(http.MethodGet, "/api/correlations?fault="+f, "", acme()))
		if w.Code != http.StatusOK {
			t.Fatalf("fault=%s: status %d", f, w.Code)
		}
		want := strings.TrimSuffix(f, "%20")
		if !strings.Contains((*sqls)[0], corrFaultExpr+" = '"+want+"'") {
			t.Errorf("fault=%s not applied in the pick:\n%s", f, (*sqls)[0])
		}
	}
	for _, bad := range []string{"CONFIRMED", "x%27+OR+1", "likely", "%27"} {
		sqls, _ := corrFakeCHRows(t, `[]`)
		s := corrTestServer(t)
		w := httptest.NewRecorder()
		s.handleCorrelations(w, req(http.MethodGet, "/api/correlations?fault="+bad, "", acme()))
		if w.Code != http.StatusBadRequest || len(*sqls) != 0 {
			t.Errorf("fault=%q: status %d, %d queries; want 400 and none", bad, w.Code, len(*sqls))
		}
	}
}

// §3a: the list, its counts and the claim never cross a tenant.
func TestCorrelationsFaultClaimIsolation(t *testing.T) {
	routes := map[string]func(s *server, r *http.Request, w *httptest.ResponseRecorder){
		"/api/correlations":         func(s *server, r *http.Request, w *httptest.ResponseRecorder) { s.handleCorrelations(w, r) },
		"/api/correlations/stats":   func(s *server, r *http.Request, w *httptest.ResponseRecorder) { s.handleCorrelationStats(w, r) },
		"/api/correlations/summary": func(s *server, r *http.Request, w *httptest.ResponseRecorder) { s.handleCorrelationsSummary(w, r) },
	}
	for path, call := range routes {
		for _, tc := range []struct {
			name   string
			query  string
			claims jwtClaims
			want   string
		}{
			{"own tenant", "", acme(), "acme"},
			{"as_tenant into another org is ignored", "?as_tenant=globex", acme(), "acme"},
			{"the other org sees only itself", "", globex(), "globex"},
		} {
			t.Run(path+" "+tc.name, func(t *testing.T) {
				sqls, scopes := corrFakeCHRows(t, `[]`)
				s := corrTestServer(t)
				w := httptest.NewRecorder()
				call(s, req(http.MethodGet, path+tc.query, "", tc.claims), w)
				if w.Code != http.StatusOK {
					t.Fatalf("status = %d (body %s)", w.Code, w.Body.String())
				}
				for i, sc := range *scopes {
					if sc != tc.want {
						t.Fatalf("TENANT LEAK: read %d ran at tenant_scope=%q, want %q\nSQL: %s", i, sc, tc.want, (*sqls)[i])
					}
				}
				for _, q := range *sqls {
					if strings.Contains(q, "fault_claim") && !strings.Contains(q, "netops.corr_current") {
						t.Errorf("the claim is read from somewhere other than the row-policied projection:\n%s", q)
					}
				}
			})
		}
	}
}

// verdict_tier is an Enum8, which trimBoth refuses (ClickHouse error 43): on a real store the
// totals of the case list answered 502.
func TestCorrFaultExprReadsTheTierAsText(t *testing.T) {
	if strings.Contains(corrFaultExpr, "trimBoth(verdict_tier)") {
		t.Fatal("read verdict_tier with toString before trimming it")
	}
}
