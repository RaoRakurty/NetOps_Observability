// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// rca_reports_list_test.go — the management RCA library (#113 point 3 follow-
// up). Pins: the bounded two-phase evaluation (SQL prefilter cap + per-
// candidate promotion evaluation through the SHARED report pipeline), the
// auto/manual union + dedupe, the no-silent-caps disclosure, and the §3a
// isolation contract: tenant A never sees tenant B's confirmed objects or
// manual promotions; an empty cross view is an empty list, not a 404.

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"netops/backend/internal/rca"
	"strings"
	"testing"
	"time"
)

// ---- prefilter shape (pure) -------------------------------------------------

func TestRcaLibraryPrefilterSQLIsBounded(t *testing.T) {
	sql := rcaLibraryPrefilterSQL(30)
	for _, must := range []string{
		"FROM netops.corr_current FINAL",
		"verdict_tier = 'confirmed'",
		"state != 'merged'",
		// duration reuses the promotion constant (owner-tuned 2m) — never drifts
		fmt.Sprintf("dateDiff('second', window_start, window_end) >= %d", int(rca.PromotionMinDuration.Seconds())),
		// owner D3: the prefilter is a superset over all three triggers
		fmt.Sprintf("JSONLength(affected, 'sites') >= %d", rca.MultiSiteMin),
		fmt.Sprintf("HAVING count() >= %d", rca.RepeatOffenderMin),
		"window_end >= now() - INTERVAL 3196800 SECOND", // 30 days + the 7-day repeat lookback
		"window_end >= now() - INTERVAL 2592000 SECOND", // 30 days, bounded window
		"ORDER BY window_end DESC",
		fmt.Sprintf("LIMIT %d", rcaLibraryEvalCap),
	} {
		if !strings.Contains(sql, must) {
			t.Errorf("prefilter SQL missing %q:\n%s", must, sql)
		}
	}
}

// ---- fake CH: corr_current prefilter + per-object slice, scope-enforced -----

type libFakeObj struct {
	owner string
	meta  map[string]any
	sigs  []map[string]any
	// apart: nothing observed joins the case's two confirming sources.
	apart bool
}

// libEdges — the observed dependency that joins the router's event to the
// application's errors, so the two confirm one fault.
func libEdges() []map[string]any {
	return []map[string]any{{"from_node": "device:wan-r2:bgp_adjacency_change", "to_node": "app:portal:app_error_rate_high",
		"grounding_kind": "topo", "grounding_ref": "path:obs-1", "weight": float64(1)}}
}

// libAutoMeta — a confirmed 20-minute case whose report auto-promotes once its
// real-user impact signals (libImpactSigs) attach.
func libAutoMeta(owner, trigger string) map[string]any {
	hyp, _ := json.Marshal(map[string]any{"ranking": map[string]any{"hypotheses": []any{map[string]any{
		"id": "sig.ent.wan-edge.bgp-peer-down", "confidence": 0.9, "confidence_label": "confirmed",
		"satisfied": []string{"app_error_rate_high", "bgp_adjacency_change"}, "missing": []string{}, "contradicted": false,
		// owner D3: the confirming pair is two MEASUREMENT sources — the edge
		// router's routing events and the load balancer's traffic records.
		"verdict": map[string]any{"verdict_tier": "confirmed", "owner": "isp",
			"independent_pair":   []string{"lb-1", "wan-r2"},
			"trusted_modalities": []string{"control_plane", "passive_flow"}},
	}}}})
	return map[string]any{
		"version": "3", "tenant_id": owner, "state": "open", "merged_into": "",
		"window_start": "2026-07-12T18:10:00Z", "window_end": "2026-07-12T18:30:00Z",
		"trigger_signal": trigger,
		"verdict_tier":   "confirmed", "top_hypothesis": "sig.ent.wan-edge.bgp-peer-down", "top_confidence": "0.9",
		"evidence_missing": "[]", "hypotheses": string(hyp), "affected": "{}",
		"layer_coverage": "{}", "app_impact": "{}", "attribution": "{}",
	}
}

// libSuspectedMeta — a case that can NEVER auto-promote (suspected verdict).
func libSuspectedMeta(owner, trigger string) map[string]any {
	m := libAutoMeta(owner, trigger)
	m["verdict_tier"] = "suspected"
	return m
}

func libSig(id, ts, kind string) map[string]any {
	return map[string]any{
		"signal_id": id, "ts": ts, "ingest_ts": ts, "source": "flow", "kind": kind,
		"observer_type": "device", "observer_id": "lb-1", "collection_path": "direct",
		"modality_class": "passive_flow", "clock_quality": "",
		"entity_type": "app", "entity_id": "portal", "entity_tokens": "[]",
		"severity": "crit", "value": float64(0), "baseline": float64(0), "deviation": float64(0),
		"metric_name": "", "attrs": "{}", "onset_uncertainty_s": float64(0),
		"phase": "", "clear_ts": "", "probe_scope": "", "probe_authority": "", "classification_source": "",
	}
}

// libImpactSigs: two attached real-user impact anomalies 15 minutes apart —
// confirmed real-user impact + duration comfortably over the 2m threshold.
func libImpactSigs(trigger string) []map[string]any {
	return []map[string]any{
		libSig(trigger, "2026-07-12 18:11:00", "app_error_rate_high"),
		libSig("22222222-2222-2222-2222-222222222222", "2026-07-12 18:26:00", "app_error_rate_high"),
		libRouterSig("33333333-3333-3333-3333-333333333333", "2026-07-12 18:12:00"),
	}
}

// libRouterSig — the edge router's own routing event: the second measurement
// plane of the confirming pair.
func libRouterSig(id, ts string) map[string]any {
	s := libSig(id, ts, "bgp_adjacency_change")
	s["source"], s["observer_id"], s["modality_class"] = "trap", "wan-r2", "control_plane"
	s["entity_type"], s["entity_id"] = "device", "wan-r2"
	return s
}

// libFakeCH emulates the row-policy-scoped reads: the corr_current prefilter
// answers per scope; per-object slice reads answer only when the object is
// visible to the request's tenant_scope. Captures every scope seen.
func libFakeCH(t *testing.T, prefilter map[string][]string, objs map[string]libFakeObj, repeat ...int) *[]string {
	t.Helper()
	var scopes []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		sql := string(b)
		scope := r.URL.Query().Get("tenant_scope")
		scopes = append(scopes, scope)
		w.Header().Set("Content-Type", "application/json")
		rows := func(rs []map[string]any) {
			b, _ := json.Marshal(rs)
			_, _ = w.Write([]byte(`{"meta":[],"data":` + string(b) + `,"rows":` + intToString(len(rs)) + `}`))
		}
		empty := func() { _, _ = w.Write([]byte(`{"meta":[],"data":[],"rows":0}`)) }
		visible := func(owner string) bool { return scope == owner || scope == "__all__" }

		switch {
		case strings.Contains(sql, "AS repeat_count"):
			// owner D3 repeat-offender count — answered only for a real tenant
			// scope (the row policies would return nothing to "__none__"). acme
			// and globex EACH hold `repeat` such cases: a tenant scope sees its
			// own, a cross scope sees both unless the query names one tenant.
			n := 0
			if len(repeat) > 0 && scope != "" && scope != "__none__" {
				n = repeat[0]
				if scope == "__all__" && !strings.Contains(sql, "tenant_id = '") {
					n = 2 * repeat[0]
				}
			}
			rows([]map[string]any{{"repeat_count": fmt.Sprint(n)}})
		case strings.Contains(sql, "FROM netops.corr_signals AS s"):
			// Recoveries after the window: the app and the peer of acme's cases, answered
			// for acme's scope only (the row policies would return nothing to another).
			if scope != "acme" || !strings.Contains(sql, "tenant_id = 'acme'") {
				empty()
				return
			}
			rows([]map[string]any{
				{"kind": "app_error_rate_high_clear", "modality_class": "passive_flow", "entity_type": "app", "entity_id": "portal", "severity": "info", "seen_at": "2026-07-12 18:35:00"},
				{"kind": "bgp_adjacency_change_clear", "modality_class": "control_plane", "entity_type": "device", "entity_id": "wan-r2", "severity": "info", "seen_at": "2026-07-12 18:34:00"},
			})
		case strings.Contains(sql, "FROM netops.corr_current"):
			var out []map[string]any
			for _, id := range prefilter[scope] {
				out = append(out, map[string]any{"correlation_id": id})
			}
			rows(out)
		case strings.Contains(sql, "max(archived_version)"):
			rows([]map[string]any{{"av": "1"}})
		case strings.Contains(sql, "FROM netops.corr_signals_archive"):
			for id, o := range objs {
				if strings.Contains(sql, "archived_for = '"+id+"'") && visible(o.owner) {
					rows(o.sigs)
					return
				}
			}
			empty()
		case strings.Contains(sql, "FROM netops.corr_edges"):
			for id, o := range objs {
				if strings.Contains(sql, "'"+id+"'") && visible(o.owner) && !o.apart {
					rows(libEdges())
					return
				}
			}
			empty()
		case strings.Contains(sql, "FROM netops.corr_objects"):
			for id, o := range objs {
				if strings.Contains(sql, "correlation_id = '"+id+"'") && visible(o.owner) {
					rows([]map[string]any{o.meta})
					return
				}
			}
			empty()
		default:
			empty()
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CLICKHOUSE_URL", srv.URL)
	t.Setenv("CLICKHOUSE_PASSWORD", "")
	return &scopes
}

func libResponse(t *testing.T, w *httptest.ResponseRecorder) (reports []rcaLibraryReport, evaluated int, truncated bool) {
	t.Helper()
	var body struct {
		Reports   []rcaLibraryReport `json:"reports"`
		Evaluated int                `json:"evaluated"`
		Truncated bool               `json:"truncated"`
		WindowDay int                `json:"window_days"`
	}
	if err := json.NewDecoder(w.Body).Decode(&body); err != nil {
		t.Fatalf("decode: %v", err)
	}
	return body.Reports, body.Evaluated, body.Truncated
}

const (
	libAutoID      = "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa" // acme, auto-promotes
	libSuspectID   = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb" // acme, confirmed-prefilter shape but suspected → filtered in phase (b)
	libManualID    = "cccccccc-cccc-cccc-cccc-cccccccccccc" // acme, suspected + manual promotion
	libGlobexOwnID = "dddddddd-dddd-dddd-dddd-dddddddddddd" // globex, manual promotion
)

func libObjs() map[string]libFakeObj {
	return map[string]libFakeObj{
		libAutoID:      {owner: "acme", meta: libAutoMeta("acme", "11111111-1111-1111-1111-111111111111"), sigs: libImpactSigs("11111111-1111-1111-1111-111111111111")},
		libSuspectID:   {owner: "acme", meta: libSuspectedMeta("acme", "11111111-1111-1111-1111-111111111111"), sigs: libImpactSigs("11111111-1111-1111-1111-111111111111")},
		libManualID:    {owner: "acme", meta: libSuspectedMeta("acme", "11111111-1111-1111-1111-111111111111"), sigs: libImpactSigs("11111111-1111-1111-1111-111111111111")},
		libGlobexOwnID: {owner: "globex", meta: libSuspectedMeta("globex", "11111111-1111-1111-1111-111111111111"), sigs: libImpactSigs("11111111-1111-1111-1111-111111111111")},
	}
}

func TestRcaLibraryAutoManualUnionAndPhaseBFilter(t *testing.T) {
	libFakeCH(t, map[string][]string{"acme": {libAutoID, libSuspectID}}, libObjs())
	s := promoServer(t)
	_ = s.rcaPromotions.Set("acme", libManualID, rca.PromotionRecord{PromotedBy: "ops@acme", PromotedAt: "2026-07-18 12:00:00 UTC"})

	w := httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", acme()))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d (%s)", w.Code, w.Body.String())
	}
	reports, evaluated, truncated := libResponse(t, w)
	if truncated {
		t.Fatal("3 candidates must not report truncation")
	}
	if evaluated != 3 {
		t.Fatalf("evaluated = %d, want 3 (2 prefilter + 1 manual)", evaluated)
	}
	got := map[string]string{}
	for _, r := range reports {
		got[r.CorrelationID] = r.Promotion.Basis
	}
	if len(reports) != 2 {
		t.Fatalf("want auto + manual only, got %v", got)
	}
	if got[libAutoID] != "auto" {
		t.Fatalf("confirmed real outage must list with basis auto: %v", got)
	}
	if got[libManualID] != "manual" {
		t.Fatalf("manual promotion must union in with basis manual: %v", got)
	}
	if _, ok := got[libSuspectID]; ok {
		t.Fatal("phase (b) must filter a prefiltered-but-unpromoted candidate")
	}
	// Library rows are projections of the BUILT report — spot-check fields.
	for _, r := range reports {
		if r.CorrelationID == libAutoID {
			if r.Title == "" || r.DisplayID == "" || r.ReportType == "" {
				t.Fatalf("row missing display fields: %+v", r)
			}
			if r.States.Analysis != "confirmed" || r.States.Impact != "confirmed" {
				t.Fatalf("auto row states = %+v", r.States)
			}
			if r.AtAGlance.Where == "" || r.AtAGlance.What == "" {
				t.Fatalf("at_a_glance missing: %+v", r.AtAGlance)
			}
		}
	}
}

func TestRcaLibraryDedupesManualAlsoInPrefilter(t *testing.T) {
	libFakeCH(t, map[string][]string{"acme": {libAutoID}}, libObjs())
	s := promoServer(t)
	// the same id is BOTH prefiltered and manually promoted — one row, manual wins
	_ = s.rcaPromotions.Set("acme", libAutoID, rca.PromotionRecord{PromotedBy: "ops@acme", PromotedAt: "2026-07-18 12:00:00 UTC"})

	w := httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", acme()))
	reports, evaluated, _ := libResponse(t, w)
	if evaluated != 1 || len(reports) != 1 {
		t.Fatalf("dedupe failed: evaluated=%d rows=%d", evaluated, len(reports))
	}
	if reports[0].Promotion.Basis != "manual" {
		t.Fatalf("explicit manual record must be the reported basis, got %q", reports[0].Promotion.Basis)
	}
}

func TestRcaLibraryDisclosesTruncation(t *testing.T) {
	// A full prefilter page (= the cap) must disclose truncation — no silent caps.
	ids := make([]string, rcaLibraryEvalCap)
	for i := range ids {
		ids[i] = fmt.Sprintf("%08x-0000-0000-0000-000000000000", i)
	}
	libFakeCH(t, map[string][]string{"acme": ids}, nil) // none resolvable → all skipped as 404
	s := promoServer(t)

	w := httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", acme()))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d", w.Code)
	}
	reports, evaluated, truncated := libResponse(t, w)
	if !truncated {
		t.Fatal("a full prefilter page must set truncated=true")
	}
	if evaluated != rcaLibraryEvalCap || len(reports) != 0 {
		t.Fatalf("evaluated=%d rows=%d", evaluated, len(reports))
	}
}

func TestRcaLibraryRejectsNonGet(t *testing.T) {
	libFakeCH(t, nil, nil)
	s := promoServer(t)
	w := httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodPost, "/api/correlations/rca-reports", "{}", acme()))
	if w.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST = %d, want 405", w.Code)
	}
}

// ---- §3a isolation ----------------------------------------------------------

func TestRcaLibraryTenantIsolation(t *testing.T) {
	// acme has a confirmed auto outage + a manual promotion; globex has ONLY its
	// own manual promotion. Each caller's library is exactly its own view.
	scopes := libFakeCH(t, map[string][]string{"acme": {libAutoID}}, libObjs())
	s := promoServer(t)
	_ = s.rcaPromotions.Set("acme", libManualID, rca.PromotionRecord{PromotedBy: "ops@acme", PromotedAt: "2026-07-18 12:00:00 UTC"})
	_ = s.rcaPromotions.Set("globex", libGlobexOwnID, rca.PromotionRecord{PromotedBy: "ops@globex", PromotedAt: "2026-07-18 12:00:00 UTC"})

	// acme: its two promoted cases, nothing of globex's.
	w := httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", acme()))
	reports, _, _ := libResponse(t, w)
	for _, r := range reports {
		if r.CorrelationID == libGlobexOwnID {
			t.Fatal("TENANT LEAK: acme listed globex's manual promotion")
		}
	}
	if len(reports) != 2 {
		t.Fatalf("acme rows = %d, want 2", len(reports))
	}

	// globex: only its own manual promotion — never acme's confirmed object,
	// never acme's manual record.
	w = httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", globex()))
	if w.Code != http.StatusOK {
		t.Fatalf("cross view must be an empty/own list, not an error: %d", w.Code)
	}
	reports, _, _ = libResponse(t, w)
	if len(reports) != 1 || reports[0].CorrelationID != libGlobexOwnID {
		t.Fatalf("globex must see exactly its own promotion, got %+v", reports)
	}

	// a tenant with nothing promoted gets an empty list, not a 404.
	w = httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "",
		jwtClaims{Sub: "n@nobody", Role: RoleOperator, Tenant: "nobody"}))
	if w.Code != http.StatusOK {
		t.Fatalf("empty tenant = %d, want 200", w.Code)
	}
	reports, _, _ = libResponse(t, w)
	if len(reports) != 0 {
		t.Fatalf("empty tenant must list nothing, got %+v", reports)
	}

	// every ClickHouse read carried a tenant scope — none escaped unscoped.
	for _, sc := range *scopes {
		if sc == "" {
			t.Fatal("a library read reached ClickHouse without a tenant_scope")
		}
	}
}

// Owner D3 (2026-11-11): a SUSPECTED object the same cause hit on the same
// device ≥ 3 times in 7 days is a repeat offender — the library lists it with
// basis auto, trigger repeat_offender. The count is read under the caller's
// tenant scope.
func TestRcaLibraryRepeatOffenderPromotes(t *testing.T) {
	m := libSuspectedMeta("acme", "11111111-1111-1111-1111-111111111111")
	m["affected"] = `{"devices":["wan-r2"]}`
	objs := map[string]libFakeObj{libSuspectID: {owner: "acme", meta: m, sigs: libImpactSigs("11111111-1111-1111-1111-111111111111")}}
	scopes := libFakeCH(t, map[string][]string{"acme": {libSuspectID}}, objs, rca.RepeatOffenderMin)
	s := promoServer(t)
	w := httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", acme()))
	reports, _, _ := libResponse(t, w)
	if len(reports) != 1 || reports[0].Promotion.Basis != "auto" || reports[0].Promotion.Trigger != "repeat_offender" {
		t.Fatalf("repeat offender must list as auto/repeat_offender: %+v", reports)
	}
	for _, sc := range *scopes {
		if sc == "__all__" {
			t.Fatalf("a tenant caller's reads must never run cross-tenant: %v", *scopes)
		}
	}

	// two occurrences are not enough
	libFakeCH(t, map[string][]string{"acme": {libSuspectID}}, objs, rca.RepeatOffenderMin-1)
	w = httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", acme()))
	if reports, _, _ := libResponse(t, w); len(reports) != 0 {
		t.Fatalf("2 of 3 must not promote: %+v", reports)
	}
}

// A platform operator opening acme's case gets acme's repeat count, not the sum of
// every tenant's: globex's identical history on a device of the same name must
// neither inflate the count nor make acme's case a repeat offender (§3a).
func TestRcaRepeatOffenderCountIsTheOwnersForAPlatformOperator(t *testing.T) {
	m := libSuspectedMeta("acme", "11111111-1111-1111-1111-111111111111")
	m["affected"] = `{"devices":["wan-r2"]}`
	objs := map[string]libFakeObj{libSuspectID: {owner: "acme", meta: m, sigs: libImpactSigs("11111111-1111-1111-1111-111111111111")}}
	libFakeCH(t, nil, objs, rca.RepeatOffenderMin-1)
	s := promoServer(t)
	read := func(c jwtClaims) rca.Report {
		t.Helper()
		rep, status, err := s.buildRcaReportForIDAt(req(http.MethodGet, "/api/correlations/"+libSuspectID+"/rca-report", "", c), c, libSuspectID, 0, s.reportNow())
		if err != nil || status != http.StatusOK {
			t.Fatalf("status %d err %v", status, err)
		}
		return rep
	}
	own, cross := read(acme()), read(platformOwner())
	for who, rep := range map[string]rca.Report{"owner": own, "platform operator": cross} {
		if !rep.Recurrence.Known || rep.Recurrence.Count7d != rca.RepeatOffenderMin-1 {
			t.Errorf("%s: recurrence = %+v, want acme's %d", who, rep.Recurrence, rca.RepeatOffenderMin-1)
		}
		if rep.Promotion.Trigger == "repeat_offender" {
			t.Errorf("%s: another tenant's history made acme's case a repeat offender", who)
		}
	}
}

// The report reads the recovery that comes after the case window, at the caller's own
// tenant scope: acme's case recovers, globex's identical case must not borrow it (§3a).
func TestRcaReportReadsRecoveryAfterTheWindowPerTenant(t *testing.T) {
	scopes := libFakeCH(t, nil, libObjs())
	s := promoServer(t)
	// A day after the fixtures' July windows: inside netops.corr_signals'
	// retention, where the later read is still made (TRACKER 555).
	s.rcaClock = func() time.Time { return time.Date(2026, 7, 13, 12, 0, 0, 0, time.UTC) }
	read := func(id string, c jwtClaims) rca.Report {
		t.Helper()
		rep, status, err := s.buildRcaReportForIDAt(req(http.MethodGet, "/api/correlations/"+id+"/rca-report", "", c), c, id, 0, s.reportNow())
		if err != nil || status != http.StatusOK {
			t.Fatalf("%s: status %d err %v", id, status, err)
		}
		return rep
	}
	if rep := read(libAutoID, acme()); rep.Times.RecoveredAt != "2026-07-12 18:35:00 UTC" {
		t.Fatalf("recovered_at = %q (%s: %s)", rep.Times.RecoveredAt, rep.States.Recovery, rep.States.RecoveryBasis)
	}
	if rep := read(libGlobexOwnID, globex()); rep.Times.RecoveredAt != "" {
		t.Fatalf("another tenant's recovery was used: %q", rep.Times.RecoveredAt)
	}
	for _, sc := range *scopes {
		if sc != "acme" && sc != "globex" {
			t.Errorf("a read ran at scope %q", sc)
		}
	}
}

// A stored "confirmed" whose two sources nothing joins is a suspected fault (owner
// decision 2026-12-24), so it gets no automatic RCA document.
func TestRcaLibraryListsNoUnrelatedConfirmation(t *testing.T) {
	objs := libObjs()
	auto := objs[libAutoID]
	auto.apart = true
	objs[libAutoID] = auto
	libFakeCH(t, map[string][]string{"acme": {libAutoID}}, objs)
	s := promoServer(t)
	w := httptest.NewRecorder()
	s.handleRcaReportsLibrary(w, req(http.MethodGet, "/api/correlations/rca-reports", "", acme()))
	if reports, evaluated, _ := libResponse(t, w); w.Code != http.StatusOK || evaluated != 1 || len(reports) != 0 {
		t.Fatalf("status %d, evaluated %d, listed %d; want 200, 1, 0", w.Code, evaluated, len(reports))
	}
}
