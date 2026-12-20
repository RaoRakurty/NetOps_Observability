// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// rca_hypothesis_evidence_isolation_test.go — CLAUDE.md §3a rule 5 for RCA v3 E6
// (per-hypothesis evidence rows on the RCA report). Proven here:
//   - own-only: tenant A's report carries A's evidence ids, never B's;
//   - the corr_evidence read carries the OWNER clause (tenant_id = '<owner>'),
//     beside the caller's row-policy scope;
//   - a foreign-tenant row returned anyway (a row-policy gap) is dropped in Go;
//   - cross-tenant report → 404, so no evidence of B is ever served to A;
//   - ?as_tenant into another org is ignored.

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
	hevCorrA = "aaaaaaaa-3333-4333-8333-aaaaaaaaaaaa"
	hevCorrB = "bbbbbbbb-4444-4444-8444-bbbbbbbbbbbb"
	hevTpl   = "sig.ent.access.local-link-fault"
)

type hevFake struct {
	mu    sync.Mutex
	evSQL []string
}

func (f *hevFake) evidenceSQL() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.evSQL...)
}

// hevFakeCH answers each object's slice only for a scope that reaches its
// owner (the row policy). Its corr_evidence answer ALSO carries a row stamped
// with the other tenant — a policy gap the Go side must still refuse.
func hevFakeCH(t *testing.T, owners map[string]string) *hevFake {
	t.Helper()
	f := &hevFake{}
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
				hyp, _ := json.Marshal(map[string]any{"ranking": map[string]any{"hypotheses": []any{map[string]any{
					"id": hevTpl, "confidence": 0.6, "confidence_label": "suspected",
					"satisfied": []string{"link_state_change"}, "missing": []string{}, "contradicted": false,
					"verdict": map[string]any{"verdict_tier": "suspected", "owner": "netops"},
				}}}})
				rows([]map[string]any{{
					"version": "2", "tenant_id": owner, "state": "open", "merged_into": "",
					"window_start": "2026-11-12T04:50:00Z", "window_end": "2026-11-12T04:55:00Z",
					"trigger_signal": sigID, "verdict_tier": "suspected", "top_hypothesis": hevTpl,
					"top_confidence": "0.6", "evidence_missing": "[]", "hypotheses": string(hyp),
					"affected": "{}", "layer_coverage": "{}", "app_impact": "{}", "attribution": "{}",
				}})
			case strings.Contains(sql, "max(archived_version)"):
				rows([]map[string]any{{"av": "1"}})
			case strings.Contains(sql, "FROM netops.corr_signals_archive"):
				rows([]map[string]any{topoCtxSig(sigID, "interface", "dev-"+owner+":Gi1", "link_state_change", "crit", "dev-"+owner)})
			case strings.Contains(sql, "FROM netops.corr_evidence"):
				f.mu.Lock()
				f.evSQL = append(f.evSQL, sql)
				f.mu.Unlock()
				foreign := "foreign-tenant"
				rows([]map[string]any{
					{"signal_id": sigID, "tenant_id": owner, "subject_kind": "hypothesis", "subject_id": hevTpl,
						"role": "supports", "note": "clause=link_state_change required n=1 shown=1"},
					{"signal_id": sigID, "tenant_id": foreign, "subject_kind": "hypothesis", "subject_id": hevTpl,
						"role": "contradicts", "note": "clause=x discriminator n=1 shown=1"},
				})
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
	return f
}

type hevHyp struct {
	ID       string `json:"id"`
	Evidence *struct {
		Supporting []struct {
			SignalID string `json:"signal_id"`
			Clause   string `json:"clause"`
		} `json:"supporting"`
		Contradicting []struct {
			SignalID string `json:"signal_id"`
		} `json:"contradicting"`
	} `json:"evidence"`
}

func TestRCAHypothesisEvidenceIsolation(t *testing.T) {
	t.Setenv("VICTORIA_URL", "http://127.0.0.1:1")
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	fixed := time.Date(2026, 11, 12, 5, 0, 0, 0, time.UTC)
	s.rcaClock = func() time.Time { return fixed }
	owner := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (tenant, token string) {
		st, body := do(t, srv, "POST", "/api/orgs", owner, map[string]any{"name": "Hev Org " + name})
		if st != 201 {
			t.Fatalf("org %s: %d %s", name, st, body)
		}
		org := idOf(t, body)
		st, body = do(t, srv, "POST", "/api/tenants", owner, map[string]any{"name": "Hev Tenant " + name, "org_id": org})
		if st != 201 {
			t.Fatalf("tenant %s: %d %s", name, st, body)
		}
		tenant = idOf(t, body)
		user := "hev-user-" + name
		st, body = do(t, srv, "POST", "/api/users", owner, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenant})
		if st != 201 {
			t.Fatalf("user %s: %d %s", name, st, body)
		}
		return tenant, login(t, srv, user, "Passw0rd!2345").Token
	}
	aTen, aTok := mk("A")
	bTen, bTok := mk("B")
	fake := hevFakeCH(t, map[string]string{hevCorrA: aTen, hevCorrB: bTen})

	report := func(token, corr, asTenant string) (int, []hevHyp, string) {
		path := "/api/correlations/" + corr + "/rca-report"
		if asTenant != "" {
			path += "?as_tenant=" + asTenant
		}
		st, body := do(t, srv, "GET", path, token, nil)
		var out struct {
			Hypotheses []hevHyp `json:"hypotheses"`
		}
		if st == http.StatusOK {
			if err := json.Unmarshal(body, &out); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
		return st, out.Hypotheses, string(body)
	}

	// 1) own-only: A reads A — A's evidence, owner clause on the read, the
	//    foreign-stamped row dropped.
	st, hyps, raw := report(aTok, hevCorrA, "")
	if st != http.StatusOK {
		t.Fatalf("owner read: %d %s", st, raw)
	}
	var h *hevHyp
	for i := range hyps {
		if hyps[i].ID == hevTpl {
			h = &hyps[i]
		}
	}
	if h == nil || h.Evidence == nil || len(h.Evidence.Supporting) != 1 || h.Evidence.Supporting[0].Clause != "link_state_change" {
		t.Fatalf("A's hypothesis evidence missing: %s", raw)
	}
	if len(h.Evidence.Contradicting) != 0 || strings.Contains(raw, "foreign-tenant") {
		t.Fatalf("a row stamped with another tenant reached the report: %s", raw)
	}
	sqls := fake.evidenceSQL()
	if len(sqls) == 0 || !strings.Contains(sqls[len(sqls)-1], "tenant_id = '"+aTen+"'") {
		t.Fatalf("corr_evidence read lacks the owner clause: %v", sqls)
	}

	// 2) cross-tenant: B reading A's case is a 404 (never reveal the id).
	if st, _, raw := report(bTok, hevCorrA, ""); st != http.StatusNotFound {
		t.Fatalf("B read A's report: %d %s", st, raw)
	}
	// 3) as_tenant into another org is ignored: A cannot reach B's case.
	if st, _, raw := report(aTok, hevCorrB, bTen); st != http.StatusNotFound {
		t.Fatalf("A ?as_tenant=B read B's report: %d %s", st, raw)
	}
	for _, q := range fake.evidenceSQL() {
		if strings.Contains(q, hevCorrB) {
			t.Fatalf("an evidence read of B's case ran for A: %s", q)
		}
	}
	// B's own read still works and carries only B's ids.
	if st, hyps, raw := report(bTok, hevCorrB, ""); st != http.StatusOK || len(hyps) == 0 || strings.Contains(raw, hevCorrA[24:]) {
		t.Fatalf("B own read: %d %s", st, raw)
	}
}
