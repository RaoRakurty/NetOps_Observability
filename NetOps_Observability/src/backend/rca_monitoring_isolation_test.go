// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// rca_monitoring_isolation_test.go — CLAUDE.md §3a rule 5 for the RCA monitoring
// check (RCA v3 R2b), on the org_isolation_test.go template: through the REAL
// router and auth middleware, two orgs each with one tenant, one operator user
// and a device with the SAME name ("core-rtr-1") under different inventory ids.
// Each org has a recovered case on that device. It asserts:
//
//   - own-only: A's report checks A's device id and A's signals only;
//   - a cross-tenant principal (the platform owner) reading B's report checks
//     B's id only, though A's same-named device is visible to it;
//   - cross-tenant get → 404, and nothing of B's is read on A's behalf;
//   - ?as_tenant into another org is ignored.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"netops/backend/models"
)

const (
	monCorrA = "aaaaaaaa-3333-4333-8333-aaaaaaaaaaaa"
	monCorrB = "bbbbbbbb-4444-4444-8444-bbbbbbbbbbbb"
)

// monCalls records what each fake store was asked.
type monCalls struct {
	mu  sync.Mutex
	vm  []string // query_range queries
	sql []string // recurrence reads
}

func (c *monCalls) add(vm bool, s string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if vm {
		c.vm = append(c.vm, s)
	} else {
		c.sql = append(c.sql, s)
	}
}

func (c *monCalls) reset() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.vm, c.sql = nil, nil
}

func (c *monCalls) snapshot() (vm, sql []string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]string(nil), c.vm...), append([]string(nil), c.sql...)
}

// monFakeCH answers each object's slice only to a scope that reaches its owner,
// and records the recurrence reads.
func monFakeCH(t *testing.T, owners map[string]string, calls *monCalls) {
	t.Helper()
	monFakeCHWith(t, owners, calls, "{}")
}

// monFakeCHWith is monFakeCH with the ranking of the case. With a ranking, the port went down
// because its router restarted, so the evidence rules the ranked explanation out.
func monFakeCHWith(t *testing.T, owners map[string]string, calls *monCalls, hypotheses string) {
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
		if strings.Contains(sql, "NOT endsWith(kind, '_clear')") {
			calls.add(false, sql)
			rows(nil) // nothing came back
			return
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
					"top_confidence": "0.5", "evidence_missing": "[]", "hypotheses": hypotheses,
					"affected": `{"devices":["core-rtr-1"]}`, "layer_coverage": "{}", "app_impact": "{}", "attribution": "{}",
				}})
			case strings.Contains(sql, "max(archived_version)"):
				rows([]map[string]any{{"av": "1"}})
			case hypotheses != "{}" && strings.Contains(sql, "FROM netops.corr_edges"):
				rows([]map[string]any{{
					"from_node": "device:core-rtr-1:device_restart", "to_node": "interface:core-rtr-1:Gi1:link_state_change",
					"grounding_kind": "device", "grounding_ref": "core-rtr-1", "weight": "0.9", "direction_conf": "0.5", "direction_basis": "",
				}})
			case strings.Contains(sql, "FROM netops.corr_signals_archive"):
				down := topoCtxSig(trig, "interface", "core-rtr-1:Gi1", "link_state_change", "crit", "core-rtr-1")
				up := topoCtxSig("33333333-3333-4333-8333-"+id[24:], "interface", "core-rtr-1:Gi1", "link_state_change_clear", "info", "core-rtr-1")
				up["ts"], up["clear_ts"] = "2026-11-12 04:52:00", "2026-11-12 04:52:00"
				if hypotheses == "{}" {
					rows([]map[string]any{down, up})
					return
				}
				restart := topoCtxSig("44444444-4444-4444-8444-"+id[24:], "device", "core-rtr-1", "device_restart", "high", "core-rtr-1")
				rows([]map[string]any{down, up, restart})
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

// monFakeVM answers collector_target_up = 1 at every step for every device id
// the query names, and records the queries.
func monFakeVM(t *testing.T, calls *monCalls) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		calls.add(true, q.Get("query")+" | "+strings.Join(q["extra_filters[]"], " , "))
		start, _ := strconv.ParseInt(q.Get("start"), 10, 64)
		end, _ := strconv.ParseInt(q.Get("end"), 10, 64)
		step, _ := strconv.ParseInt(q.Get("step"), 10, 64)
		var result []map[string]any
		for _, id := range []string{"a-rtr", "b-rtr"} {
			if !strings.Contains(q.Get("query"), id) {
				continue
			}
			var values [][2]any
			for ts := start; ts <= end && step > 0; ts += step {
				values = append(values, [2]any{float64(ts), "1"})
			}
			result = append(result, map[string]any{"metric": map[string]string{"device": id}, "values": values})
		}
		out, _ := json.Marshal(map[string]any{"status": "success", "data": map[string]any{"resultType": "matrix", "result": result}})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("VICTORIA_URL", srv.URL)
}

func TestRcaMonitoringCheckIsTheOwnersOnly(t *testing.T) {
	calls := &monCalls{}
	monFakeVM(t, calls)
	srv, s := newTestServerState(t)
	s.rcaPromotions = newRcaPromotionStore("")
	// 04:52 recovery + 30 min window + 5 min settle = 05:27: the check is due.
	fixed := time.Date(2026, 11, 12, 5, 40, 0, 0, time.UTC)
	s.rcaClock = func() time.Time { return fixed }
	owner := login(t, srv, "admin", "Passw0rd!2345").Token
	mk := func(name string) (tenant, token string) {
		st, body := do(t, srv, "POST", "/api/orgs", owner, map[string]any{"name": "Mon Org " + name})
		if st != 201 {
			t.Fatalf("create org %s: %d %s", name, st, body)
		}
		org := idOf(t, body)
		st, body = do(t, srv, "POST", "/api/tenants", owner, map[string]any{"name": "Mon Tenant " + name, "org_id": org})
		if st != 201 {
			t.Fatalf("create tenant %s: %d %s", name, st, body)
		}
		tenant = idOf(t, body)
		user := "mon-user-" + name
		st, body = do(t, srv, "POST", "/api/users", owner, map[string]any{
			"username": user, "password": "Passw0rd!2345", "role": "operator", "tenant_id": tenant,
		})
		if st != 201 {
			t.Fatalf("create user %s: %d %s", name, st, body)
		}
		return tenant, login(t, srv, user, "Passw0rd!2345").Token
	}
	aTen, aTok := mk("A")
	bTen, _ := mk("B")
	for _, d := range []models.Device{
		{ID: "a-rtr", Name: "core-rtr-1", Address: "10.1.0.1", TenantID: aTen, Source: "snmp", LastSeen: fixed},
		{ID: "b-rtr", Name: "core-rtr-1", Address: "10.2.0.1", TenantID: bTen, Source: "snmp", LastSeen: fixed},
	} {
		if err := s.discovery.Upsert(d); err != nil {
			t.Fatalf("upsert %s: %v", d.ID, err)
		}
	}
	monFakeCH(t, map[string]string{monCorrA: aTen, monCorrB: bTen}, calls)

	read := func(token, corr, asTenant string) (int, string, string) {
		t.Helper()
		calls.reset()
		path := "/api/correlations/" + corr + "/rca-report"
		if asTenant != "" {
			path += "?as_tenant=" + asTenant
		}
		st, body := do(t, srv, "GET", path, token, nil)
		var out struct {
			States struct {
				Monitoring      string `json:"monitoring"`
				MonitoringBasis string `json:"monitoring_basis"`
			} `json:"states"`
		}
		if st == http.StatusOK {
			if err := json.Unmarshal(body, &out); err != nil {
				t.Fatalf("decode %s: %v", path, err)
			}
		}
		return st, out.States.Monitoring, out.States.MonitoringBasis
	}
	readsOnly := func(who, wantID, wantTenant, otherID, otherTenant string) {
		t.Helper()
		vm, sql := calls.snapshot()
		if len(vm) == 0 || len(sql) == 0 {
			t.Fatalf("%s: the check did not read (vm %d, sql %d)", who, len(vm), len(sql))
		}
		for _, q := range vm {
			if !strings.Contains(q, wantID) || strings.Contains(q, otherID) {
				t.Errorf("%s: telemetry read %q, want %s only", who, q, wantID)
			}
		}
		for _, q := range sql {
			if !strings.Contains(q, "tenant_id = '"+wantTenant+"'") || strings.Contains(q, otherTenant) {
				t.Errorf("%s: recurrence read not the owner's:\n%s", who, q)
			}
		}
	}

	// 1) own-only: A's case is checked against A's device and A's signals.
	st, mon, basis := read(aTok, monCorrA, "")
	if st != http.StatusOK || mon != "completed_no_recurrence" {
		t.Fatalf("A own report: %d monitoring %q (%s)", st, mon, basis)
	}
	readsOnly("A own", "a-rtr", aTen, "b-rtr", bTen)

	// 2) cross-tenant get → 404, and nothing of B's is read.
	if st, _, _ := read(aTok, monCorrB, ""); st != http.StatusNotFound {
		t.Fatalf("A reading B's report: %d, want 404", st)
	}
	if vm, sql := calls.snapshot(); len(vm) != 0 || len(sql) != 0 {
		t.Fatalf("A's 404 still read B's evidence: vm %v sql %v", vm, sql)
	}

	// 3) ?as_tenant into another org is ignored.
	if st, _, _ := read(aTok, monCorrB, bTen); st != http.StatusNotFound {
		t.Fatalf("A ?as_tenant=B reading B's report: %d, want 404", st)
	}
	st, mon, _ = read(aTok, monCorrA, bTen)
	if st != http.StatusOK || mon != "completed_no_recurrence" {
		t.Fatalf("A ?as_tenant=B own report: %d %q", st, mon)
	}
	readsOnly("A as_tenant=B", "a-rtr", aTen, "b-rtr", bTen)

	// 4) the platform owner reading B's case checks B's device only — never A's
	// same-named one, though it can see both.
	st, mon, basis = read(owner, monCorrB, "")
	if st != http.StatusOK || mon != "completed_no_recurrence" {
		t.Fatalf("owner reading B: %d monitoring %q (%s)", st, mon, basis)
	}
	readsOnly("owner on B", "b-rtr", bTen, "a-rtr", aTen)

	// 5) the cross-tenant platform principal sees BOTH same-named devices; it
	// must still check only the case owner's.
	plat := platformOwner()
	if n := len(s.visibleDevicesFor(plat)); n != 2 {
		t.Fatalf("setup: the platform principal sees %d devices, want both", n)
	}
	for _, c := range []struct{ corr, id, ten, otherID, otherTen string }{
		{monCorrA, "a-rtr", aTen, "b-rtr", bTen}, {monCorrB, "b-rtr", bTen, "a-rtr", aTen},
	} {
		calls.reset()
		rep, status, err := s.buildRcaReportForIDAt(req(http.MethodGet, "/api/correlations/"+c.corr+"/rca-report", "", plat), plat, c.corr, 0, fixed)
		if err != nil || status != http.StatusOK || rep.States.Monitoring != "completed_no_recurrence" {
			t.Fatalf("platform on %s: %d %v monitoring %q (%s)", c.corr, status, err, rep.States.Monitoring, rep.States.MonitoringBasis)
		}
		readsOnly("platform on "+c.corr, c.id, c.ten, c.otherID, c.otherTen)
	}
}

func TestRcaOwnedDeviceIDNeverGuesses(t *testing.T) {
	devs := []models.Device{
		{ID: "r1-id", Name: "edge-1", Address: "10.0.0.1"},
		{ID: "r2-id", Name: "edge-2", Address: "10.0.0.2"},
		{ID: "r3-id", Name: "edge-2", Address: "10.0.0.3"},
		{ID: "r4-id", Name: "edge-4", Address: "10.0.0.3"},
	}
	for _, c := range []struct {
		name, want string
		ok         bool
	}{
		{"r2-id", "r2-id", true},    // the inventory id itself
		{"EDGE-1", "r1-id", true},   // a name only one device carries
		{"edge-2", "", false},       // two devices carry it
		{"10.0.0.2", "r2-id", true}, // a unique address
		{"10.0.0.3", "", false},     // a shared address
		{"edge-9", "", false},       // none
	} {
		if got, ok := rcaOwnedDeviceID(devs, c.name); got != c.want || ok != c.ok {
			t.Errorf("%q → %q %v, want %q %v", c.name, got, ok, c.want, c.ok)
		}
	}
}
