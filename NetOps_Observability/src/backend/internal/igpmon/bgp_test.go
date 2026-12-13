// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package igpmon

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

// bgp_test.go — the BGP session table (bgp.go): the engine-mirroring verdict,
// the precise FSM state, the reason, the names, and the isolation of every read.

func lbl(kv ...string) map[string]string {
	m := map[string]string{}
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = kv[i+1]
	}
	return m
}

const (
	qBGPState  = "device_bgp_peer_state"
	qBGPAdmin  = "device_bgp_peer_admin_status"
	qBGPAS     = "device_bgp_peer_remote_as"
	qBGPPfx    = "sum by (device, vrf, peer) (device_bgp_pfx_in)"
	qBGPTrans  = "increase(device_bgp_fsm_transitions[3600s])"
	qBGPChg    = "changes(device_bgp_peer_state[3600s])"
	qBGPLast   = "tlast_change_over_time(device_bgp_peer_state[3600s])"
	qBGPSince  = "tlast_change_over_time((device_bgp_peer_state == bool 6)[604800s:300s])"
	qBGPUptime = "device_sysuptime"
)

type bgpResp struct {
	Sessions []BGPSession `json:"sessions"`
	Counts   BGPCounts    `json:"counts"`
	Coverage BGPCoverage  `json:"coverage"`
	Notes    []string     `json:"notes"`
}

func decodeBGP(t *testing.T, raw []byte) bgpResp {
	t.Helper()
	var out bgpResp
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("decode: %v (%s)", err, raw)
	}
	return out
}

func sessionOf(t *testing.T, r bgpResp, device, peer string) BGPSession {
	t.Helper()
	for _, s := range r.Sessions {
		if s.Device == device && s.Peer == peer {
			return s
		}
	}
	t.Fatalf("no session %s/%s in %+v", device, peer, r.Sessions)
	return BGPSession{}
}

func TestClassifyBGPMirrorsTheEngine(t *testing.T) {
	cases := []struct {
		name            string
		state, admin    int
		belowFor, upSec int64
		want            BGPHealth
	}{
		{"established", 6, 2, -1, -1, BGPEstablished},
		{"established even when admin says stop", 6, 1, -1, -1, BGPEstablished},
		{"idle past dwell and grace", 1, 2, 3600, 86400, BGPDown},
		{"active, admin unknown = start", 3, 0, 3600, 86400, BGPDown},
		{"admin-stopped idle is not a fault (D8)", 1, 1, 86400, 86400, BGPAdminDown},
		{"inside the 300 s dwell", 2, 2, 120, 86400, BGPStarting},
		{"exactly the dwell is a fault", 2, 2, 300, 86400, BGPDown},
		{"inside the 600 s restart grace", 1, 2, 3600, 200, BGPStarting},
		{"unknown dwell and uptime never hold the verdict back", 1, 2, -1, -1, BGPDown},
		{"a value outside the FSM is not established", 0, 2, -1, -1, BGPDown},
	}
	for _, c := range cases {
		if got := classifyBGP(c.state, c.admin, c.belowFor, c.upSec); got != c.want {
			t.Errorf("%s: classifyBGP(%d,%d,%d,%d) = %s, want %s", c.name, c.state, c.admin, c.belowFor, c.upSec, got, c.want)
		}
	}
}

func TestBGPStateNamesArePreciseNeverDown(t *testing.T) {
	want := map[int]string{1: "idle", 2: "connect", 3: "active", 4: "opensent", 5: "openconfirm", 6: "established", 0: "unknown", 7: "unknown"}
	for v, name := range want {
		if got := bgpStateName(v); got != name {
			t.Errorf("bgpStateName(%d) = %q, want %q", v, got, name)
		}
	}
}

// bgpLab programs the two live lab cases and two quieter rows:
//   - cedge-80 → 10.100.100.100 Idle for days (down, with a NOTIFICATION reason);
//   - cedge-81 → 192.168.200.34 established but flapping (25 changes in the hour);
//   - cedge-81 → 10.0.0.9 stopped by the operator (admin_down, not a fault);
//   - cedge-80 → 10.255.0.81 established — an iBGP loopback of cedge-81.
func bgpLab(h *harness) {
	now := h.now.Unix()
	h.samples[qBGPState] = []Sample{
		{Labels: lbl("device", "cedge-80", "peer", "10.100.100.100", "vrf", "1"), Value: 1},
		{Labels: lbl("device", "cedge-81", "peer", "192.168.200.34", "vrf", "1"), Value: 6},
		{Labels: lbl("device", "cedge-81", "peer", "10.0.0.9"), Value: 1},
		{Labels: lbl("device", "cedge-80", "peer", "10.255.0.81"), Value: 6},
		{Labels: lbl("peer", "10.9.9.9"), Value: 6}, // no device: not a session
	}
	h.samples[qBGPAdmin] = []Sample{
		{Labels: lbl("device", "cedge-80", "peer", "10.100.100.100", "vrf", "1"), Value: 2},
		{Labels: lbl("device", "cedge-81", "peer", "10.0.0.9"), Value: 1},
	}
	h.samples[qBGPAS] = []Sample{
		{Labels: lbl("device", "cedge-80", "peer", "10.100.100.100", "vrf", "1"), Value: 65010},
	}
	h.samples[qBGPPfx] = []Sample{
		{Labels: lbl("device", "cedge-81", "peer", "192.168.200.34", "vrf", "1"), Value: 812},
	}
	h.samples[qBGPTrans] = []Sample{
		{Labels: lbl("device", "cedge-81", "peer", "192.168.200.34", "vrf", "1"), Value: 12.4},
	}
	h.samples[qBGPChg] = []Sample{
		{Labels: lbl("device", "cedge-81", "peer", "192.168.200.34", "vrf", "1"), Value: 25},
	}
	h.samples[qBGPLast] = []Sample{
		{Labels: lbl("device", "cedge-81", "peer", "192.168.200.34", "vrf", "1"), Value: float64(now - 90)},
		{Labels: lbl("device", "cedge-80", "peer", "10.100.100.100", "vrf", "1"), Value: float64(now - 3500)},
	}
	h.samples[qBGPSince] = []Sample{
		{Labels: lbl("device", "cedge-80", "peer", "10.100.100.100", "vrf", "1"), Value: float64(now - 3*86400)},
		{Labels: lbl("device", "cedge-81", "peer", "192.168.200.34", "vrf", "1"), Value: float64(now - 90)},
		{Labels: lbl("device", "cedge-81", "peer", "10.0.0.9"), Value: float64(now - 7*86400)},
	}
	h.samples[qBGPUptime] = []Sample{
		{Labels: lbl("device", "cedge-80"), Value: 864000 * 100},
		{Labels: lbl("device", "cedge-81"), Value: 864000 * 100},
	}
	h.names = &NameIndex{
		Devices: map[string]DeviceRef{"cedge-80": {ID: "cedge-80", Name: "cEdge-80"}, "cedge-81": {ID: "cedge-81", Name: "cEdge-81"}},
		Addrs:   map[string]Iface{"10.255.0.81": {Device: "cedge-81", IfName: "Loopback0"}, "10.255.0.80": {Device: "cedge-80", IfName: "Loopback0"}},
	}
	h.devices["cedge-80"] = Device{ID: "cedge-80", Name: "cEdge-80", TenantID: "acme"}
	h.devices["cedge-81"] = Device{ID: "cedge-81", Name: "cEdge-81", TenantID: "acme"}
	h.rows = []map[string]any{{
		"device": "cedge-80", "peer": "10.100.100.100",
		"last_down_ms": jsonInt((now - 3*86400) * 1000), "reason_ms": jsonInt((now - 3*86400) * 1000),
		"reason": "hold time expired", "code": "4/0", "reason_source": "syslog",
		"recent": []any{},
	}, {
		"device": "cedge-81", "peer": "192.168.200.34",
		"last_down_ms": jsonInt((now - 200) * 1000), "reason_ms": "0", "reason": "", "code": "", "reason_source": "",
		"recent": []any{
			[]any{jsonInt((now - 200) * 1000), "11111111-1111-1111-1111-111111111111", "down"},
			[]any{jsonInt((now - 90) * 1000), "22222222-2222-2222-2222-222222222222", "up"},
			[]any{jsonInt((now - 90) * 1000), "22222222-2222-2222-2222-222222222222", "up"}, // the archive copy
			[]any{"x"}, // malformed: skipped
		},
	}}
}

func TestBGPSessionsLabCasesAreObvious(t *testing.T) {
	h := newHarness(t)
	bgpLab(h)
	w, _ := h.get("/api/protocols/bgp/sessions?since=1h")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	r := decodeBGP(t, w.Body.Bytes())
	if len(r.Sessions) != 4 {
		t.Fatalf("want 4 sessions (the device-less series dropped), got %d", len(r.Sessions))
	}

	idle := sessionOf(t, r, "cedge-80", "10.100.100.100")
	if idle.State != "idle" || idle.Health != BGPDown || idle.Admin != "start" {
		t.Errorf("idle peer: state %q health %q admin %q", idle.State, idle.Health, idle.Admin)
	}
	if idle.PeerAS == nil || *idle.PeerAS != 65010 || idle.VRF != "1" {
		t.Errorf("idle peer AS/VRF: %+v", idle)
	}
	if idle.LastReason != "hold time expired" || idle.LastReasonCode != "4/0" || idle.LastReasonSource != "syslog" || idle.LastReasonAt == "" {
		t.Errorf("idle peer reason: %+v", idle)
	}
	if idle.StateSince == "" || idle.StateSinceAtLeast {
		t.Errorf("idle peer: down since %q (at least %v), want 3 days ago", idle.StateSince, idle.StateSinceAtLeast)
	}
	if idle.Changes != 0 || idle.LastChange != "" {
		t.Errorf("idle peer did not change in the window: changes %d last %q", idle.Changes, idle.LastChange)
	}
	if idle.PrefixesReceived != nil || idle.EstablishedTransitions != nil {
		t.Errorf("an uncollected count must be null, not 0: %+v", idle)
	}
	if idle.DeviceUptimeSeconds == nil || *idle.DeviceUptimeSeconds != 864000 {
		t.Errorf("uptime: %v", idle.DeviceUptimeSeconds)
	}

	flap := sessionOf(t, r, "cedge-81", "192.168.200.34")
	if flap.State != "established" || flap.Health != BGPEstablished || flap.Changes != 25 {
		t.Errorf("flapping peer: %+v", flap)
	}
	if flap.EstablishedTransitions == nil || *flap.EstablishedTransitions != 12 {
		t.Errorf("established transitions = %v, want 12 (rounded increase)", flap.EstablishedTransitions)
	}
	if flap.PrefixesReceived == nil || *flap.PrefixesReceived != 812 {
		t.Errorf("prefixes = %v", flap.PrefixesReceived)
	}
	if flap.LastChange == "" || flap.LastDown == "" {
		t.Errorf("flapping peer has no last change/down: %+v", flap)
	}
	if len(flap.Events) != 2 || flap.Events[0].SignalID != "11111111-1111-1111-1111-111111111111" || flap.Events[1].State != "up" {
		t.Errorf("events (deduplicated, malformed skipped): %+v", flap.Events)
	}

	stopped := sessionOf(t, r, "cedge-81", "10.0.0.9")
	if stopped.Health != BGPAdminDown || stopped.State != "idle" || stopped.Admin != "stop" {
		t.Errorf("an admin-stopped peer must be admin_down, never down: %+v", stopped)
	}
	if !stopped.StateSinceAtLeast {
		t.Errorf("a peer down for the whole lookback is 'at least': %+v", stopped)
	}

	ibgp := sessionOf(t, r, "cedge-80", "10.255.0.81")
	if ibgp.PeerDevice != "cedge-81" || ibgp.PeerName != "cEdge-81" || ibgp.PeerIfName != "Loopback0" {
		t.Errorf("iBGP loopback not named: %+v", ibgp)
	}

	// Worst first: the stuck peer, then the flapping one, then admin-down, then steady.
	order := []string{r.Sessions[0].Peer, r.Sessions[1].Peer, r.Sessions[2].Peer, r.Sessions[3].Peer}
	if strings.Join(order, ",") != "10.100.100.100,192.168.200.34,10.0.0.9,10.255.0.81" {
		t.Errorf("order = %v", order)
	}
	if r.Counts != (BGPCounts{Total: 4, Established: 2, Down: 1, AdminDown: 1, Changing: 1}) {
		t.Errorf("counts = %+v", r.Counts)
	}
	want := BGPCoverage{LiveSeries: true, AdminStatus: true, RemoteAS: true, Transitions: true, Prefixes: true, Events: true}
	if r.Coverage != want {
		t.Errorf("coverage = %+v, want %+v", r.Coverage, want)
	}
}

func TestBGPSessionsDwellAndGraceAreStarting(t *testing.T) {
	h := newHarness(t)
	now := h.now.Unix()
	h.samples[qBGPState] = []Sample{
		{Labels: lbl("device", "r1", "peer", "10.0.0.1"), Value: 3},
		{Labels: lbl("device", "r2", "peer", "10.0.0.2"), Value: 2},
	}
	h.samples[qBGPSince] = []Sample{
		{Labels: lbl("device", "r1", "peer", "10.0.0.1"), Value: float64(now - 60)},
		{Labels: lbl("device", "r2", "peer", "10.0.0.2"), Value: float64(now - 3600)},
	}
	h.samples[qBGPUptime] = []Sample{{Labels: lbl("device", "r2"), Value: 300 * 100}}
	w, _ := h.get("/api/protocols/bgp/sessions?since=1h")
	r := decodeBGP(t, w.Body.Bytes())
	if s := sessionOf(t, r, "r1", "10.0.0.1"); s.Health != BGPStarting || s.State != "active" {
		t.Errorf("inside the dwell: %+v", s)
	}
	if s := sessionOf(t, r, "r2", "10.0.0.2"); s.Health != BGPStarting || s.State != "connect" {
		t.Errorf("inside the restart grace: %+v", s)
	}
	if r.Coverage.AdminStatus || r.Coverage.RemoteAS || r.Coverage.Prefixes {
		t.Errorf("an absent series must not read as covered: %+v", r.Coverage)
	}
}

func TestBGPSessionsNoSeriesIsNotZeroSessions(t *testing.T) {
	h := newHarness(t)
	w, _ := h.get("/api/protocols/bgp/sessions")
	r := decodeBGP(t, w.Body.Bytes())
	if r.Coverage.LiveSeries || len(r.Sessions) != 0 {
		t.Fatalf("no series must be live_series:false: %+v", r)
	}
	if len(r.Notes) == 0 || !strings.Contains(r.Notes[0], "no BGP session state is collected") {
		t.Errorf("notes = %v", r.Notes)
	}
	// Only the state read ran: nothing is read on behalf of no sessions.
	if len(h.vm) != 1 {
		t.Errorf("vm reads = %d, want 1", len(h.vm))
	}

	h2 := newHarness(t)
	h2.vmErr = errTestStore
	w, _ = h2.get("/api/protocols/bgp/sessions")
	r = decodeBGP(t, w.Body.Bytes())
	if r.Coverage.LiveSeries || len(r.Notes) == 0 || !strings.Contains(r.Notes[0], "could not be queried") {
		t.Errorf("a failed read must say so: %+v", r)
	}
}

func TestBGPSessionsContextReadsFailIndependently(t *testing.T) {
	h := newHarness(t)
	bgpLab(h)
	h.vmErrFor = func(q string) bool { return q == qBGPAdmin || q == qBGPSince }
	h.chErr = errTestStore
	w, _ := h.get("/api/protocols/bgp/sessions?since=1h")
	r := decodeBGP(t, w.Body.Bytes())
	if !r.Coverage.LiveSeries || r.Coverage.AdminStatus || r.Coverage.Events {
		t.Errorf("coverage = %+v", r.Coverage)
	}
	// Without the admin status every peer is started: the stopped one is down.
	if s := sessionOf(t, r, "cedge-81", "10.0.0.9"); s.Health != BGPDown || s.Admin != "" {
		t.Errorf("admin unread: %+v", s)
	}
	joined := strings.Join(r.Notes, " | ")
	for _, want := range []string{"admin status", "how long each session", "correlation store did not answer"} {
		if !strings.Contains(joined, want) {
			t.Errorf("notes %q missing %q", joined, want)
		}
	}
}

func TestBGPSessionsEveryReadIsScoped(t *testing.T) {
	h := newHarness(t)
	bgpLab(h)
	h.scopeFilters = []string{`{device=~"cedge-80|cedge-81"}`}
	h.get("/api/protocols/bgp/sessions")
	if len(h.vm) < 9 {
		t.Fatalf("expected every context read, got %d", len(h.vm))
	}
	for _, c := range h.vm {
		if len(c.filters) != 1 || c.filters[0] != `{device=~"cedge-80|cedge-81"}` {
			t.Errorf("read %q carried %v", c.query, c.filters)
		}
	}
	if len(h.ch) != 1 || h.ch[0].scope != "acme" {
		t.Errorf("ClickHouse reads: %+v", h.ch)
	}

	// A scoped principal with no boundary reads NOTHING from the metric store.
	h2 := newHarness(t)
	bgpLab(h2)
	h2.scopeFilters = nil
	w, _ := h2.get("/api/protocols/bgp/sessions")
	r := decodeBGP(t, w.Body.Bytes())
	if len(h2.vm) != 0 || r.Coverage.LiveSeries || len(r.Sessions) != 0 {
		t.Errorf("unscoped principal read the fleet: vm=%d %+v", len(h2.vm), r)
	}

	// A tenant-less scope never reaches ClickHouse.
	h3 := newHarness(t)
	bgpLab(h3)
	h3.scope = "__none__"
	h3.get("/api/protocols/bgp/sessions")
	if len(h3.ch) != 0 {
		t.Errorf("__none__ scope touched ClickHouse: %+v", h3.ch)
	}
}

func TestBGPSessionsDeviceParamIsNotAnExistenceOracle(t *testing.T) {
	h := newHarness(t)
	bgpLab(h)
	h.devices["globex-r1"] = Device{ID: "globex-r1", Name: "gx", TenantID: "globex"}
	foreign, _ := h.get("/api/protocols/bgp/sessions?device=globex-r1")
	absent, _ := h.get("/api/protocols/bgp/sessions?device=nope")
	if foreign.Code != http.StatusNotFound || absent.Code != http.StatusNotFound || foreign.Body.String() != absent.Body.String() {
		t.Errorf("foreign %d %q vs absent %d %q", foreign.Code, foreign.Body.String(), absent.Code, absent.Body.String())
	}
	h.vm, h.ch = nil, nil
	own, _ := h.get("/api/protocols/bgp/sessions?device=cedge-80")
	if own.Code != http.StatusOK {
		t.Fatalf("own device = %d", own.Code)
	}
	if h.vm[0].query != `device_bgp_peer_state{device=~"cedge-80|cEdge-80"}` {
		t.Errorf("device selector: %q", h.vm[0].query)
	}
	if !strings.Contains(h.ch[0].sql, "entity_id IN ('cedge-80','cEdge-80') OR arrayExists(x -> startsWith(entity_id, x), ['cedge-80:','cEdge-80:'])") {
		t.Errorf("event predicate: %s", h.ch[0].sql)
	}
}

func TestBGPSessionsRefusesUnknownAndOutOfRangeParams(t *testing.T) {
	h := newHarness(t)
	for _, q := range []string{"?limit=0", "?limit=5001", "?since=30d", "?since=abc", "?tenant=globex"} {
		if w, _ := h.get("/api/protocols/bgp/sessions" + q); w.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400", q, w.Code)
		}
	}
	for _, p := range []string{"/api/protocols/bgp/adjacencies", "/api/protocols/bgp/summary", "/api/protocols/ospf/sessions"} {
		if w, _ := h.get(p); w.Code != http.StatusNotFound {
			t.Errorf("%s = %d, want 404", p, w.Code)
		}
	}
	bgpLab(h)
	w, _ := h.get("/api/protocols/bgp/sessions?limit=2")
	var page struct {
		Sessions  []BGPSession `json:"sessions"`
		Truncated bool         `json:"truncated"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &page); err != nil || len(page.Sessions) != 2 || !page.Truncated {
		t.Errorf("?limit=2: %d sessions, truncated %v (%v)", len(page.Sessions), page.Truncated, err)
	}
	if page.Sessions[0].Peer != "10.100.100.100" {
		t.Errorf("a truncated answer must keep the worst rows: %+v", page.Sessions[0])
	}
	h.authzOK = false
	h.vm, h.ch = nil, nil
	if w, _ := h.get("/api/protocols/bgp/sessions"); w.Code != http.StatusForbidden || len(h.vm) != 0 || len(h.ch) != 0 {
		t.Errorf("refused caller reached a store: %d vm=%d ch=%d", w.Code, len(h.vm), len(h.ch))
	}
}

func TestBGPPeerNamesComeOnlyFromVisibleDevices(t *testing.T) {
	h := newHarness(t)
	bgpLab(h)
	// An index that over-reaches: the address belongs to another tenant's router.
	h.devices["globex-r1"] = Device{ID: "globex-r1", Name: "gx-edge", TenantID: "globex"}
	h.names.Devices["globex-r1"] = DeviceRef{ID: "globex-r1", Name: "gx-edge"}
	h.names.Addrs["10.100.100.100"] = Iface{Device: "globex-r1", IfName: "Loopback0"}
	// And the session's own address names nobody.
	h.samples[qBGPState] = append(h.samples[qBGPState], Sample{Labels: lbl("device", "cedge-80", "peer", "10.255.0.80"), Value: 1})
	w, _ := h.get("/api/protocols/bgp/sessions")
	if strings.Contains(w.Body.String(), "gx-edge") || strings.Contains(w.Body.String(), "globex") {
		t.Fatalf("another tenant's router was named: %s", w.Body.String())
	}
	r := decodeBGP(t, w.Body.Bytes())
	if s := sessionOf(t, r, "cedge-80", "10.255.0.80"); s.PeerDevice != "" {
		t.Errorf("own address named a peer: %+v", s)
	}
}

func TestBGPEventsSQLIsBoundedAndSanitized(t *testing.T) {
	sql := bgpEventsSQL([]string{"r1", "r1", "x'); DROP TABLE t;--"}, 1000, 2000)
	for _, want := range []string{
		"FROM " + tableSignals + " WHERE kind = 'bgp_adjacency_change' AND entity_type = 'device' AND ts >= fromUnixTimestamp64Milli(toInt64(1000))",
		"UNION ALL SELECT",
		"FROM " + tableArchive + " WHERE",
		"entity_id IN ('r1','xDROPTABLEt--')",
		"['r1:','xDROPTABLEt--:']",
		"groupArrayIf((ts_ms, signal_id, state), ts_ms >= 2000)",
		"LIMIT 5000 FORMAT JSON",
	} {
		if !strings.Contains(sql, want) {
			t.Errorf("SQL missing %q:\n%s", want, sql)
		}
	}
	if strings.Contains(sql, "'x'") || strings.Contains(sql, ";") {
		t.Errorf("injection survived: %s", sql)
	}
	if strings.Contains(bgpEventsSQL(nil, 1, 2), "entity_id IN") {
		t.Error("a fleet read must not carry an empty device predicate")
	}
}

func TestBGPReadIsCountedUnderItsOwnLabel(t *testing.T) {
	h := newHarness(t)
	bgpLab(h)
	h.get("/api/protocols/bgp/sessions")
	var sb strings.Builder
	h.api.Metrics().Write(&sb)
	if !strings.Contains(sb.String(), `netops_igpmon_queries_total{proto="bgp",op="sessions"} 1`) {
		t.Errorf("metrics: %s", sb.String())
	}
	if _, ok := ProtoFrom("bgp"); ok {
		t.Error("the IGP handlers must never accept bgp")
	}
}
