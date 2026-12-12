// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package igpmon

import (
	"net/http"
	"strings"
	"testing"
	"time"
)

// verdict_test.go — the page's adjacency verdict is the correlation engine's
// (src/correlation/proactive.py, PR 5b / 5b.1), and the context it reads —
// role, dwell, uptime, vanished rows — travels the same scoped read path as the
// state itself.

func TestClassifyMirrorsTheEngineRule(t *testing.T) {
	const unknown = int64(-1)
	cases := []struct {
		name     string
		proto    Proto
		value    int
		role     int
		belowFor int64
		uptime   int64
		want     Health
	}{
		{"ospf full", ProtoOSPF, 8, 0, unknown, unknown, HealthUp},
		{"ospf 2-way, no role (older collector, O1)", ProtoOSPF, 4, 0, 86400, 86400, HealthTwoWay},
		{"ospf 2-way, not required (DROther pair)", ProtoOSPF, 4, roleNotRequired, 86400, 86400, HealthTwoWay},
		{"ospf 2-way, Full required, held past dwell", ProtoOSPF, 4, roleRequired, 400, 86400, HealthDown},
		{"ospf 2-way, Full required, inside dwell", ProtoOSPF, 4, roleRequired, 100, 86400, HealthForming},
		{"ospf exstart ignores the role", ProtoOSPF, 5, roleNotRequired, 400, 86400, HealthDown},
		{"ospf exstart inside restart grace", ProtoOSPF, 5, 0, 400, 300, HealthForming},
		{"ospf exstart, dwell and uptime unknown", ProtoOSPF, 5, 0, unknown, unknown, HealthDown},
		{"ospf down after the grace", ProtoOSPF, 1, 0, 700, 700, HealthDown},
		{"isis up", ProtoISIS, 3, 0, unknown, unknown, HealthUp},
		{"isis init past dwell", ProtoISIS, 2, 0, 400, unknown, HealthDown},
		{"isis has no restart grace (engine: OSPF polled check only)", ProtoISIS, 2, 0, 400, 100, HealthDown},
		{"isis down inside dwell", ProtoISIS, 1, 0, 60, unknown, HealthForming},
		{"isis 2 is init, never a 2-Way", ProtoISIS, 4, 0, 400, unknown, HealthDown},
	}
	for _, c := range cases {
		if got := classify(c.proto, c.value, c.role, c.belowFor, c.uptime); got != c.want {
			t.Errorf("%s: classify = %q, want %q", c.name, got, c.want)
		}
	}
}

func TestFullRequiredIsTriState(t *testing.T) {
	if v := fullRequired(roleRequired); v == nil || !*v {
		t.Errorf("role 1 = %v, want true", v)
	}
	if v := fullRequired(roleNotRequired); v == nil || *v {
		t.Errorf("role 2 = %v, want false", v)
	}
	for _, r := range []int{0, 3, -1} {
		if v := fullRequired(r); v != nil {
			t.Errorf("role %d = %v, want null (undecided)", r, *v)
		}
	}
}

// ospfFixture seeds one OSPF router, r1, with four live neighbours, one gone
// neighbour and its uptime, plus r2 — silent — whose old series must not be
// turned into "gone" adjacencies.
func ospfFixture(t *testing.T) *harness {
	t.Helper()
	h := newHarness(t)
	h.seedDevice("r1", "r1", "acme")
	ids := []string{"r1"}
	now := h.now.Unix()
	nbr := func(peer string) map[string]string { return map[string]string{"device": "r1", "neighbor": peer} }
	h.samples[seriesQuery(ProtoOSPF.AdjMetric(), ids)] = []Sample{
		{Labels: nbr("10.0.0.2"), Value: 4}, // 2-Way, not required → healthy
		{Labels: nbr("10.0.0.3"), Value: 4}, // 2-Way, Full required, 3 days → down
		{Labels: nbr("10.0.0.4"), Value: 5}, // ExStart for 60 s → forming
		{Labels: nbr("10.0.0.5"), Value: 8}, // Full
	}
	h.samples[seriesQuery(ProtoOSPF.RoleMetric(), ids)] = []Sample{
		{Labels: nbr("10.0.0.2"), Value: roleNotRequired},
		{Labels: nbr("10.0.0.3"), Value: roleRequired},
		{Labels: nbr("10.0.0.5"), Value: 7}, // not a role value: refused, like the engine
	}
	h.samples[belowSinceQuery(ProtoOSPF, ids)] = []Sample{
		{Labels: nbr("10.0.0.3"), Value: float64(now - 3*86400)},
		{Labels: nbr("10.0.0.4"), Value: float64(now - 60)},
	}
	h.samples[goneQuery(ProtoOSPF, ids, defaultWindow)] = []Sample{
		{Labels: nbr("10.0.0.2"), Value: float64(now)},
		{Labels: nbr("10.0.0.9"), Value: float64(now - 7200)}, // dropped out of the table
		{Labels: nbr("10.0.0.9"), Value: float64(now - 9000)}, // an older label set of it
		{Labels: map[string]string{"device": "r2", "neighbor": "10.9.9.9"}, Value: float64(now - 7200)},
	}
	h.samples[seriesQuery(uptimeMetric, ids)] = []Sample{
		{Labels: map[string]string{"device": "r1"}, Value: 10 * 86400 * 100},
	}
	return h
}

func adjByPeer(t *testing.T, body map[string]any) map[string]map[string]any {
	t.Helper()
	out := map[string]map[string]any{}
	rows, _ := body["adjacencies"].([]any)
	for _, r := range rows {
		m, _ := r.(map[string]any)
		peer, _ := m["peer"].(string)
		out[m["device"].(string)+" "+peer] = m
	}
	return out
}

func TestAdjacencyRowsCarryTheEngineVerdict(t *testing.T) {
	h := ospfFixture(t)
	w, body := h.get("/api/protocols/ospf/adjacencies?device=r1")
	if w.Code != http.StatusOK {
		t.Fatalf("adjacencies = %d (%v)", w.Code, body)
	}
	rows := adjByPeer(t, body)
	want := map[string]struct {
		health string
		up     bool
	}{
		"r1 10.0.0.2": {"two_way", true},
		"r1 10.0.0.3": {"down", false},
		"r1 10.0.0.4": {"forming", false},
		"r1 10.0.0.5": {"up", true},
		"r1 10.0.0.9": {"gone", false},
	}
	for k, wv := range want {
		row, ok := rows[k]
		if !ok {
			t.Errorf("row %s missing (rows: %v)", k, rows)
			continue
		}
		if row["health"] != wv.health || row["up"] != wv.up {
			t.Errorf("%s: health=%v up=%v, want %s/%v", k, row["health"], row["up"], wv.health, wv.up)
		}
		if row["device_uptime_seconds"] != float64(10*86400) {
			t.Errorf("%s: device_uptime_seconds = %v, want %d", k, row["device_uptime_seconds"], 10*86400)
		}
	}
	if _, ok := rows["r2 10.9.9.9"]; ok {
		t.Error("a silent device's old series became a 'gone' adjacency; nothing is known about a device that stopped reporting")
	}
	if rows["r1 10.0.0.2"]["full_required"] != false || rows["r1 10.0.0.3"]["full_required"] != true {
		t.Errorf("full_required not carried: %v / %v", rows["r1 10.0.0.2"]["full_required"], rows["r1 10.0.0.3"]["full_required"])
	}
	if rows["r1 10.0.0.5"]["full_required"] != nil {
		t.Errorf("a refused role value must read as undecided, got %v", rows["r1 10.0.0.5"]["full_required"])
	}
	since := h.now.Add(-3 * 24 * time.Hour).Format(time.RFC3339)
	if rows["r1 10.0.0.3"]["below_since"] != since || rows["r1 10.0.0.3"]["below_since_at_least"] != nil {
		t.Errorf("below_since = %v (at_least %v), want %s exact", rows["r1 10.0.0.3"]["below_since"], rows["r1 10.0.0.3"]["below_since_at_least"], since)
	}
	if _, ok := rows["r1 10.0.0.2"]["below_since"]; ok {
		t.Error("a healthy 2-Way row carries a below-Full time")
	}
	if rows["r1 10.0.0.9"]["last_seen"] != h.now.Add(-2*time.Hour).Format(time.RFC3339) {
		t.Errorf("gone row last_seen = %v, want the newest of its samples", rows["r1 10.0.0.9"]["last_seen"])
	}
	if rows["r1 10.0.0.9"]["current_state"] != "gone" {
		t.Errorf("gone row current_state = %v", rows["r1 10.0.0.9"]["current_state"])
	}
}

func TestHealthCountsAndStabilityUseTheEngineRule(t *testing.T) {
	h := ospfFixture(t)
	w, body := h.get("/api/protocols/ospf/health?device=r1")
	if w.Code != http.StatusOK {
		t.Fatalf("health = %d (%v)", w.Code, body)
	}
	// up: Full + the not-required 2-Way; down: the required 2-Way + the gone
	// neighbour; forming: the 60-second ExStart.
	for k, v := range map[string]float64{"adjacencies_up": 2, "adjacencies_down": 2, "adjacencies_forming": 1, "neighbor_count": 5} {
		if body[k] != v {
			t.Errorf("%s = %v, want %v", k, body[k], v)
		}
	}
	st, _ := body["stability"].(map[string]any)
	if score, _ := st["score"].(float64); score >= 100 || score <= 0 {
		t.Errorf("stability = %v with no flaps but two adjacencies down; a stuck adjacency must lower it", st["score"])
	}
	if basis, _ := st["basis"].(string); !strings.Contains(basis, "2 adjacencies are down now out of 5") {
		t.Errorf("stability basis does not explain the stuck adjacencies: %q", basis)
	}
	if body["device_uptime_seconds"] != float64(10*86400) {
		t.Errorf("device_uptime_seconds = %v", body["device_uptime_seconds"])
	}
}

func TestStabilityWithoutAVerdictIsTheFlapScore(t *testing.T) {
	if s := stabilityScore(0, 3600, -1, -1); s.Score != 100 {
		t.Errorf("no flaps, no verdict = %v, want 100", s.Score)
	}
	if s := stabilityScore(0, 3600, 4, 0); s.Score != 100 {
		t.Errorf("no flaps, nothing down = %v, want 100", s.Score)
	}
	if s := stabilityScore(0, 3600, 3, 1); s.Score != 75 {
		t.Errorf("one of four down = %v, want 75", s.Score)
	}
}

func TestSummaryDownCountUsesTheEngineRule(t *testing.T) {
	h := newHarness(t)
	now := h.now.Unix()
	nbr := func(peer string) map[string]string { return map[string]string{"device": "r1", "neighbor": peer} }
	h.samples[seriesQuery(ProtoOSPF.AdjMetric(), nil)] = []Sample{
		{Labels: nbr("10.0.0.2"), Value: 4}, // DROther pair: healthy
		{Labels: nbr("10.0.0.3"), Value: 4}, // Full required
	}
	h.samples[seriesQuery(ProtoOSPF.RoleMetric(), nil)] = []Sample{{Labels: nbr("10.0.0.3"), Value: roleRequired}}
	h.samples[belowSinceQuery(ProtoOSPF, nil)] = []Sample{{Labels: nbr("10.0.0.3"), Value: float64(now - 3600)}}
	_, body := h.get("/api/protocols/ospf/summary")
	devs, _ := body["devices"].([]any)
	if len(devs) != 1 {
		t.Fatalf("devices = %v", body["devices"])
	}
	d := devs[0].(map[string]any)
	if d["down_adjacencies"] != float64(1) || d["forming_adjacencies"] != float64(0) || d["adjacencies"] != float64(2) {
		t.Errorf("summary = down %v forming %v total %v, want 1/0/2 (the DROther 2-Way is healthy)",
			d["down_adjacencies"], d["forming_adjacencies"], d["adjacencies"])
	}
}

func TestBelowSinceAtTheLookbackStartReadsLongerThan(t *testing.T) {
	h := ospfFixture(t)
	h.samples[belowSinceQuery(ProtoOSPF, []string{"r1"})] = []Sample{
		{Labels: map[string]string{"device": "r1", "neighbor": "10.0.0.3"}, Value: float64(h.now.Add(-sinceLookback).Unix())},
	}
	_, body := h.get("/api/protocols/ospf/adjacencies?device=r1")
	row := adjByPeer(t, body)["r1 10.0.0.3"]
	if row["below_since_at_least"] != true {
		t.Errorf("a state unchanged for the whole lookback must read 'longer than', got %v", row)
	}
}

func TestContextReadFailuresAreNotedAndFallBackLikeTheEngine(t *testing.T) {
	h := ospfFixture(t)
	h.vmErrFor = func(q string) bool { return strings.HasPrefix(q, ProtoOSPF.RoleMetric()) }
	_, body := h.get("/api/protocols/ospf/adjacencies?device=r1")
	row := adjByPeer(t, body)["r1 10.0.0.3"]
	if row["health"] != "two_way" {
		t.Errorf("without a role 2-Way must stay healthy (the engine's own fallback), got %v", row["health"])
	}
	if !hasNote(body, "Full-required role could not be read") {
		t.Errorf("a failed role read is silent: %v", notesOf(body))
	}
}

func TestEveryContextReadCarriesTheDeviceBoundary(t *testing.T) {
	h := ospfFixture(t)
	h.get("/api/protocols/ospf/adjacencies?device=r1")
	seen := map[string]bool{}
	for _, c := range h.vm {
		if len(c.filters) == 0 || c.filters[0] != h.scopeFilters[0] {
			t.Errorf("query %q was sent without the caller's extra_filters[] (%v)", c.query, c.filters)
		}
		seen[c.query] = true
	}
	for _, q := range []string{
		seriesQuery(ProtoOSPF.RoleMetric(), []string{"r1"}),
		belowSinceQuery(ProtoOSPF, []string{"r1"}),
		goneQuery(ProtoOSPF, []string{"r1"}, defaultWindow),
		seriesQuery(uptimeMetric, []string{"r1"}),
	} {
		if !seen[q] {
			t.Errorf("context read %q was not issued", q)
		}
	}
}

func TestISISNeverReadsAnOSPFRole(t *testing.T) {
	h := newHarness(t)
	h.samples[seriesQuery(ProtoISIS.AdjMetric(), nil)] = []Sample{
		{Labels: map[string]string{"device": "spine1", "isis_neighbor": "0100.0000.0002", "ifName": "ethernet-1/1.0", "isis_level": "L2"}, Value: 2},
	}
	_, body := h.get("/api/protocols/isis/adjacencies")
	for _, c := range h.vm {
		if strings.Contains(c.query, "adjacency_required") {
			t.Errorf("IS-IS read an OSPF role: %q", c.query)
		}
	}
	row := adjByPeer(t, body)["spine1 0100.0000.0002"]
	if row["health"] != "down" || row["full_required"] != nil {
		t.Errorf("IS-IS Init = %v / full_required %v, want down / null", row["health"], row["full_required"])
	}
}

func TestSPFIsReportedAsARateOverTheWindow(t *testing.T) {
	h := newHarness(t)
	h.seedDevice("leaf1", "leaf1", "acme")
	ids := []string{"leaf1"}
	h.samples[seriesQuery(ProtoISIS.SPFMetric(), ids)] = []Sample{
		{Labels: map[string]string{"device": "leaf1", "isis_level": "L2"}, Value: 90000}, // lifetime
	}
	h.samples[spfIncreaseQuery(ProtoISIS, ids, defaultWindow)] = []Sample{
		{Labels: map[string]string{"device": "leaf1", "isis_level": "L2"}, Value: 48},
	}
	_, body := h.get("/api/protocols/isis/health?device=leaf1")
	spf, _ := body["spf_runs"].(map[string]any)
	if spf["runs_in_window"] != float64(48) || spf["per_hour"] != float64(2) {
		t.Errorf("spf = %v, want 48 in the window and 2 per hour", spf)
	}
	if spf["runs"] != float64(90000) {
		t.Errorf("the lifetime counter is still reported as collected, got %v", spf["runs"])
	}
	// No increase readable → the rate is null, never 0.
	h2 := newHarness(t)
	h2.seedDevice("leaf1", "leaf1", "acme")
	h2.samples[seriesQuery(ProtoISIS.SPFMetric(), ids)] = h.samples[seriesQuery(ProtoISIS.SPFMetric(), ids)]
	_, body2 := h2.get("/api/protocols/isis/health?device=leaf1")
	spf2, _ := body2["spf_runs"].(map[string]any)
	if spf2["per_hour"] != nil || spf2["runs_in_window"] != nil {
		t.Errorf("an unread increase rendered a rate: %v", spf2)
	}
}

func TestSummaryCarriesThePerDeviceSPFRate(t *testing.T) {
	h := newHarness(t)
	h.samples[seriesQuery(ProtoOSPF.SPFMetric(), nil)] = []Sample{{Labels: map[string]string{"device": "r1", "area": "0.0.0.0"}, Value: 500}}
	h.samples[spfIncreaseQuery(ProtoOSPF, nil, defaultWindow)] = []Sample{{Labels: map[string]string{"device": "r1", "area": "0.0.0.0"}, Value: 12}}
	_, body := h.get("/api/protocols/ospf/summary")
	devs, _ := body["devices"].([]any)
	if len(devs) != 1 || devs[0].(map[string]any)["spf_per_hour"] != 0.5 {
		t.Errorf("summary spf_per_hour = %v, want 0.5", body["devices"])
	}
}

// A router whose ONLY neighbour died has no current adjacency series at all;
// the dropped neighbour must still be shown, and counted, as down.
func TestOnlyNeighbourGoneIsStillShownDown(t *testing.T) {
	h := newHarness(t)
	h.seedDevice("r1", "r1", "acme")
	ids := []string{"r1"}
	now := h.now.Unix()
	h.samples[goneQuery(ProtoOSPF, ids, defaultWindow)] = []Sample{
		{Labels: map[string]string{"device": "r1", "neighbor": "10.0.0.2"}, Value: float64(now - 3600)},
	}
	h.samples[seriesQuery(uptimeMetric, ids)] = []Sample{{Labels: map[string]string{"device": "r1"}, Value: 5000 * 100}}
	_, body := h.get("/api/protocols/ospf/health?device=r1")
	if body["adjacencies_down"] != float64(1) || !coverageOf(t, body).LiveSeries {
		t.Errorf("the only, vanished neighbour: down=%v live=%v, want 1 / true", body["adjacencies_down"], coverageOf(t, body).LiveSeries)
	}
	// With nothing gone either, the answer stays the honest "no live series",
	// but the uptime that was read is still reported.
	delete(h.samples, goneQuery(ProtoOSPF, ids, defaultWindow))
	_, body = h.get("/api/protocols/ospf/health?device=r1")
	if body["adjacencies_down"] != nil || coverageOf(t, body).LiveSeries {
		t.Errorf("no series at all must stay not-collected, got down=%v", body["adjacencies_down"])
	}
	if body["device_uptime_seconds"] != float64(5000) {
		t.Errorf("uptime dropped with the live series: %v", body["device_uptime_seconds"])
	}
}
