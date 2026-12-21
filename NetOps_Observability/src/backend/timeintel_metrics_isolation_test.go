// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// timeintel_metrics_isolation_test.go — §3a cross-org isolation guard for the
// persisted phase-metrics surface, exercised through the REAL router + auth
// middleware (org_isolation_test.go template): own-only list, acting-tenant
// override into another org ignored, platform owner sees all, and the
// backfill trigger (a cross-tenant worker operation) is platform-admin only.
//
// Store-level tenant filtering is additionally unit-proven in
// timeintel/metrics_store_test.go; this test pins the HTTP route itself.

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/timeintel"
)

func TestReliabilityTimeMetricsCrossOrgIsolation(t *testing.T) {
	srv, s := newTestServerState(t)
	store := timeintel.NewMemMetricsStore()
	s.incidentTimeMetrics = store

	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	// ── orgs A and B, each: org → tenant → tenant-scoped operator ──────────────
	fix := map[string]*orgFixture{}
	for _, name := range []string{"A", "B"} {
		st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, b)
		}
		orgID := idOf(t, b)
		st, b = do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Tenant " + name, "org_id": orgID})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, b)
		}
		tenantID := idOf(t, b)
		user := "tm-user-" + name
		st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenantID,
		})
		if st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, b)
		}
		fix[name] = &orgFixture{orgID: orgID, tenantID: tenantID, user: user, token: login(t, srv, user, "Passw0rd!2345").Token}
	}
	a, b := fix["A"], fix["B"]

	// One snapshot per tenant, stamped from the DATA (the corr object's tenant),
	// never from any request.
	now := time.Now().UTC()
	mustUpsert := func(tenant, corr string) {
		t.Helper()
		if err := store.Upsert(context.Background(), timeintel.MetricRow{
			TenantID: tenant, CorrelationID: corr, CalcVersion: "ti-1", OccurredAt: now,
		}); err != nil {
			t.Fatal(err)
		}
	}
	mustUpsert(a.tenantID, "corr-a")
	mustUpsert(b.tenantID, "corr-b")

	type listResp struct {
		Snapshots []incidentTimeMetricRow `json:"snapshots"`
	}
	list := func(token string) listResp {
		t.Helper()
		st, body := do(t, srv, "GET", "/api/reliability/time-metrics", token, nil)
		if st != 200 {
			t.Fatalf("list snapshots: %d %s", st, body)
		}
		var lr listResp
		if err := json.Unmarshal(body, &lr); err != nil {
			t.Fatal(err)
		}
		return lr
	}

	// ── own-only list: A sees exactly its own snapshot, never org B's ──────────
	lrA := list(a.token)
	if len(lrA.Snapshots) != 1 || lrA.Snapshots[0].CorrelationID != "corr-a" {
		t.Fatalf("TENANT LEAK: org-A user must see only its own snapshot: %+v", lrA.Snapshots)
	}
	lrB := list(b.token)
	if len(lrB.Snapshots) != 1 || lrB.Snapshots[0].CorrelationID != "corr-b" {
		t.Fatalf("TENANT LEAK: org-B user must see only its own snapshot: %+v", lrB.Snapshots)
	}
	// Platform owner (cross) sees both.
	if all := list(admin); len(all.Snapshots) != 2 {
		t.Fatalf("platform owner must see all snapshots: %+v", all.Snapshots)
	}

	// ── acting-tenant override into another org is ignored for a non-owner ─────
	{
		httpReq, err := http.NewRequest("GET", srv.URL+"/api/reliability/time-metrics", bytes.NewReader(nil))
		if err != nil {
			t.Fatal(err)
		}
		httpReq.Header.Set("Authorization", "Bearer "+a.token)
		httpReq.Header.Set("X-Acting-Tenant", b.tenantID)
		resp, err := http.DefaultClient.Do(httpReq)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var lr listResp
		if err := json.NewDecoder(resp.Body).Decode(&lr); err != nil {
			t.Fatal(err)
		}
		for _, row := range lr.Snapshots {
			if row.CorrelationID == "corr-b" {
				t.Fatalf("acting-tenant override must not widen a scoped caller: %+v", lr.Snapshots)
			}
		}
	}

	// ── the backfill trigger recomputes ACROSS tenants → platform-admin only ───
	if st, body := do(t, srv, "POST", "/api/reliability/time-metrics", a.token, map[string]any{}); st == http.StatusOK {
		t.Fatalf("cross-tenant backfill must be refused for a tenant operator: %d %s", st, body)
	}
}

// ── §3a: engine-inferred recovery must not cross a tenant boundary ───────────
//
// The lifecycle mapping reads a CLOSED correlation object's window end (v3:
// last_observed, never a recovery; timeintel/derive.go). That is a way for one
// tenant's object to influence another's numbers, so it needs its own isolation
// proof: tenant B's closed object must never contribute anything to tenant A's
// /api/reliability/rollups, and asking for B's id on /time-metrics must 404 —
// indistinguishable from an id that does not exist (no existence oracle).

// recoveryFakeCH answers the per-object time-metrics read the way ClickHouse
// does WITH the tenant row policy applied: a corr_objects row comes back only for
// its own tenant scope (or the cross-tenant scope). Every other read (the signal
// archive) answers empty, which is the honest "no archived signals" shape.
type recoveryFakeCH struct {
	mu     sync.Mutex
	scopes []string
	// objects: correlation id → (tenant, window_start, window_end, state)
	objects map[string]recoveryFakeObj
}

type recoveryFakeObj struct {
	tenant                 string
	windowStart, windowEnd time.Time
	state                  string
}

func newRecoveryFakeCH(t *testing.T, objects map[string]recoveryFakeObj) *recoveryFakeCH {
	t.Helper()
	f := &recoveryFakeCH{objects: objects}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		scope := r.URL.Query().Get("tenant_scope")
		body, _ := io.ReadAll(r.Body)
		sql := string(body)
		f.mu.Lock()
		f.scopes = append(f.scopes, scope)
		f.mu.Unlock()

		out := []map[string]any{}
		if strings.Contains(sql, "netops.corr_objects") {
			for id, o := range f.objects {
				if !strings.Contains(sql, id) {
					continue
				}
				if scope != "__all__" && scope != o.tenant {
					continue // the row policy hides it
				}
				iso := func(tm time.Time) string {
					if tm.IsZero() {
						return ""
					}
					return tm.UTC().Format("2006-01-02T15:04:05.000") + "Z"
				}
				out = append(out, map[string]any{
					"window_start": iso(o.windowStart), "window_end": iso(o.windowEnd),
					"created_at":   iso(o.windowStart.Add(30 * time.Second)),
					"verdict_tier": "confirmed", "top_confidence": 0.9, "state": o.state,
					"hypotheses":       `{"ranking":{"hypotheses":[{"verdict":{"owner":"isp"}}]}}`,
					"evidence_missing": "[]", "affected": `{"devices":["wan-r2"]}`,
				})
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"data": out})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CLICKHOUSE_URL", srv.URL)
	return f
}

func TestInferredRecoveryCrossOrgIsolation(t *testing.T) {
	const (
		idA = "a1a1a1a1-1111-4111-8111-a1a1a1a1a1a1"
		idB = "b1b1b1b1-2222-4222-8222-b1b1b1b1b1b1"
		idX = "c1c1c1c1-3333-4333-8333-c1c1c1c1c1c1" // never exists
	)
	srv, s := newTestServerState(t)
	store := timeintel.NewMemMetricsStore()
	s.incidentTimeMetrics = store
	admin := login(t, srv, "admin", "Passw0rd!2345").Token

	fix := map[string]*orgFixture{}
	for _, name := range []string{"A", "B"} {
		st, b := do(t, srv, "POST", "/api/orgs", admin, map[string]any{"name": "Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, b)
		}
		orgID := idOf(t, b)
		st, b = do(t, srv, "POST", "/api/tenants", admin, map[string]any{"name": "Tenant " + name, "org_id": orgID})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, b)
		}
		tenantID := idOf(t, b)
		user := "rec-user-" + name
		st, b = do(t, srv, "POST", "/api/users", admin, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenantID,
		})
		if st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, b)
		}
		fix[name] = &orgFixture{orgID: orgID, tenantID: tenantID, user: user, token: login(t, srv, user, "Passw0rd!2345").Token}
	}
	a, b := fix["A"], fix["B"]

	base := time.Now().UTC().Add(-2 * time.Hour).Truncate(time.Millisecond)
	newRecoveryFakeCH(t, map[string]recoveryFakeObj{
		// A's object is still OPEN: it has no recovery of its own.
		idA: {tenant: a.tenantID, windowStart: base, state: "open"},
		// B's object CLOSED — the only recovery evidence in the whole fixture.
		idB: {tenant: b.tenantID, windowStart: base, windowEnd: base.Add(8 * time.Minute), state: "closed"},
	})

	// ── per-object /time-metrics: B sees its own inferred recovery ─────────────
	recoveryOf := func(token, id string) (int, timeIntelResponse) {
		t.Helper()
		st, body := do(t, srv, "GET", "/api/correlations/"+id+"/time-metrics", token, nil)
		var out timeIntelResponse
		if st == http.StatusOK {
			if err := json.Unmarshal(body, &out); err != nil {
				t.Fatalf("decode time-metrics: %v (%s)", err, body)
			}
		}
		return st, out
	}
	st, own := recoveryOf(b.token, idB)
	if st != http.StatusOK {
		t.Fatalf("own-tenant time-metrics must succeed, got %d", st)
	}
	// v3 mapping (governance policy 5): B's closed object states its last
	// observation, never a recovery.
	var last *timeIntelLifecycleRow
	for i := range own.Lifecycle {
		switch own.Lifecycle[i].EventType {
		case timeintel.EvLastObserved:
			last = &own.Lifecycle[i]
		case timeintel.EvRecovered, timeintel.EvServiceRestored:
			t.Fatalf("a closed window stamped a recovery: %+v", own.Lifecycle[i])
		}
	}
	if last == nil {
		t.Fatal("tenant B's CLOSED object must state its last observation")
	}
	if last.Source != timeintel.SrcInferred || !last.At.Equal(base.Add(8*time.Minute)) || last.Class != timeintel.ProvInferred {
		t.Fatalf("last_observed stamp wrong: %+v", *last)
	}
	if own.CurrentBottleneck == timeintel.DriverWorkflow {
		t.Errorf("a closed object must not report workflow_not_connected: %q", own.BottleneckMessage)
	}

	// A's OWN object is open → no last observation. Per object, not global.
	if st, mine := recoveryOf(a.token, idA); st != http.StatusOK {
		t.Fatalf("own-tenant open object must still serve, got %d", st)
	} else {
		for _, row := range mine.Lifecycle {
			if row.EventType == timeintel.EvLastObserved || row.EventType == timeintel.EvRecovered {
				t.Fatalf("an OPEN object must expose no end: %+v", row)
			}
		}
	}

	// ── cross-tenant id → 404, byte-identical to an id that does not exist ─────
	stCross, bodyCross := do(t, srv, "GET", "/api/correlations/"+idB+"/time-metrics", a.token, nil)
	if stCross != http.StatusNotFound {
		t.Fatalf("TENANT LEAK: org-A reading org-B's time-metrics returned %d %s", stCross, bodyCross)
	}
	stUnknown, bodyUnknown := do(t, srv, "GET", "/api/correlations/"+idX+"/time-metrics", a.token, nil)
	if stUnknown != stCross || string(bodyUnknown) != string(bodyCross) {
		t.Fatalf("cross-tenant 404 (%s) differs from unknown-id 404 (%s) — an existence oracle", bodyCross, bodyUnknown)
	}

	// ── rollups: B's recovery must never appear in A's window ─────────────────
	now := time.Now().UTC()
	closedSnap := func(tenant, corr string, recoveryMs int64, end timeintel.TimestampSource) timeintel.MetricRow {
		return timeintel.MetricRow{
			TenantID: tenant, CorrelationID: corr, CalcVersion: timeIntelCalcVersion,
			OccurredAt: now.Add(-time.Hour), CalculatedAt: now, State: "closed", Owner: "isp",
			Group: map[string]string{"device": "wan-r2"},
			Metrics: []timeintel.TimeMetric{{
				Name: timeintel.MetricTTRRecovery, Complete: true, EndEvent: timeintel.EvRecovered,
				DurationMs: recoveryMs, IsInferred: end == timeintel.SrcInferred, EndSource: end,
				// The class ti-2 stamps: an operator-entered recovery with its
				// actor is operator_confirmed; a quiet end is inferred.
				EndClass: map[timeintel.TimestampSource]timeintel.ProvenanceClass{
					timeintel.SrcUserEntered: timeintel.ProvOperatorConfirmed, timeintel.SrcInferred: timeintel.ProvInferred}[end],
			}},
		}
	}
	// Only tenant B has recovered incidents: one measured (an operator-entered
	// recovery), one that only went quiet (inferred — never in the stats, but
	// counted as left out, in B's rollup only: RCA v3 R2c).
	if err := store.Upsert(context.Background(), closedSnap(b.tenantID, "corr-b-closed", 480_000, timeintel.SrcUserEntered)); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(context.Background(), closedSnap(b.tenantID, "corr-b-quiet", 999_000, timeintel.SrcInferred)); err != nil {
		t.Fatal(err)
	}
	if err := store.Upsert(context.Background(), timeintel.MetricRow{
		TenantID: a.tenantID, CorrelationID: "corr-a-open", CalcVersion: timeIntelCalcVersion,
		OccurredAt: now.Add(-time.Hour), CalculatedAt: now, State: "open", Owner: "isp",
		Group: map[string]string{"device": "lan-sw1"},
	}); err != nil {
		t.Fatal(err)
	}

	rollupOf := func(token string) (map[string]map[string]any, int) {
		t.Helper()
		st, body := do(t, srv, "GET", "/api/reliability/rollups?since=2592000", token, nil)
		if st != http.StatusOK {
			t.Fatalf("rollups: %d %s", st, body)
		}
		var out struct {
			Rollup struct {
				Metrics  map[string]map[string]any `json:"metrics"`
				Excluded int                       `json:"inferred_recovery_excluded"`
			} `json:"rollup"`
		}
		if err := json.Unmarshal(body, &out); err != nil {
			t.Fatalf("decode rollups: %v (%s)", err, body)
		}
		return out.Rollup.Metrics, out.Rollup.Excluded
	}
	aMetrics, aExcluded := rollupOf(a.token)
	if _, leaked := aMetrics["ttr_recovery"]; leaked {
		t.Fatal("TENANT LEAK: org-A's rollup carries a recovery it has no recovered incident for")
	}
	if aExcluded != 0 {
		t.Fatalf("TENANT LEAK: org-A's rollup counts %d of org-B's quiet cases", aExcluded)
	}
	bMetrics, bExcluded := rollupOf(b.token)
	recStat, ok := bMetrics["ttr_recovery"]
	if !ok {
		t.Fatal("org-B owns the only measured recovery and must see its ttr_recovery stats")
	}
	if n, _ := recStat["incident_count"].(float64); n != 1 {
		t.Fatalf("org-B's recovery stats must count only the measured recovery, got %v", recStat)
	}
	if bExcluded != 1 {
		t.Fatalf("org-B's quiet case must be counted as left out, got %d", bExcluded)
	}
}

// ── §3a: the backfill's NEW source must be scoped exactly as its old one ─────
//
// Tracker 197 moved the fold's read from netops.corr_objects to the
// netops.corr_current projection. Both carry the STRICT tenant row policy
// (chschema.StrictRowPolicyDDL: a row is visible only to its own tenant, or to
// a caller that explicitly asked for the cross-tenant scope), so the move is
// isolation-neutral ONLY if the new read still travels the same scoped path.
// "Still travels it" is not something a code review can see once, because the
// wire is where it is decided — so it is asserted here.
//
// Three things, which together are the whole §3a argument for this worker:
//
//  1. Every read the pass issues carries tenant_scope on the wire. A read that
//     forgot it would be evaluated with an UNSET setting, which is the shape
//     ClickHouse answers with Code 115 rather than silently widening — but a
//     read that CHANGED it (to a single tenant, say) would quietly halve the
//     backfill, and nothing else in the suite would notice.
//  2. The scope is __all__, and that is CORRECT here rather than a leak: this
//     is a platform worker whose HTTP trigger is requirePlatformAdmin and whose
//     output is written back under each object's OWN tenant. It never widens a
//     CALLER's view of anything.
//  3. The rows land default-closed. A tenant-scoped list returns that tenant's
//     snapshot and nothing else, and the tenant comes from the DATA (the row's
//     own tenant_id column), never from a request body.
func TestTimeIntelBackfillProjectionReadIsTenantScopedOnTheWire(t *testing.T) {
	useTimeIntelKV(t)
	base := time.Now().UTC().Add(-2 * time.Hour)
	f := newSynthCH(t, []synthCorr{
		{tenant: "org-a", id: "aaaaaaaa-1111-4111-8111-111111111111", version: 1, created: base, seamType: "DIA"},
		{tenant: "org-b", id: "bbbbbbbb-2222-4222-8222-222222222222", version: 1, created: base.Add(time.Minute), seamType: "SDWAN"},
	})
	m := timeintel.NewMemMetricsStore()
	s := &server{incidentTimeMetrics: m}
	if _, err := s.backfillIncidentTimeMetrics(context.Background(), timeIntelBackfillLookback); err != nil {
		t.Fatalf("backfill: %v", err)
	}

	// 1 + 2: the scope, on every query, including the corr_current fold read.
	f.mu.Lock()
	params := append([]url.Values(nil), f.params...)
	fetches := append([]string(nil), f.fetchSQL...)
	f.mu.Unlock()
	if len(fetches) == 0 {
		t.Fatal("the pass issued no fold read — this test would prove nothing")
	}
	for _, sql := range fetches {
		if !strings.Contains(sql, "FROM netops.corr_current AS c FINAL") {
			t.Errorf("the fold read is not against the row-policied projection:\n%s", sql)
		}
	}
	for i, q := range params {
		if got := q.Get("tenant_scope"); got != "__all__" {
			t.Errorf("query %d carries tenant_scope=%q, want %q — the row policy is evaluated against this setting",
				i, got, "__all__")
		}
	}

	// 3: default-closed rows, stamped from the data.
	for _, tc := range []struct{ tenant, id, seam string }{
		{"org-a", "aaaaaaaa-1111-4111-8111-111111111111", "DIA"},
		{"org-b", "bbbbbbbb-2222-4222-8222-222222222222", "SDWAN"},
	} {
		own, err := m.List(context.Background(), tc.tenant, false, 10)
		if err != nil {
			t.Fatalf("list %s: %v", tc.tenant, err)
		}
		if len(own) != 1 {
			t.Fatalf("CROSS-TENANT LEAK: %s sees %d snapshots, want exactly its own 1", tc.tenant, len(own))
		}
		if own[0].TenantID != tc.tenant || own[0].CorrelationID != tc.id || own[0].SeamType != tc.seam {
			t.Errorf("%s got %+v — the snapshot must be its OWN object, with its own projected seam type",
				tc.tenant, own[0])
		}
	}
}
