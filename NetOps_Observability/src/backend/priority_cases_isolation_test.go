// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// priority_cases_isolation_test.go — §3a for the case-priority reads (tracker 551
// step 3). The evaluator lists cases across tenants, but every case is read in its
// owner's own scope, and a row from another tenant is never taken as the case's.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"netops/backend/internal/priorityeval"
	"netops/backend/topology"
)

const (
	prioCaseA = "0b5c2a4e-6d0f-4c35-9b1a-2f7d8e9a1c01"
	prioCaseB = "1c6d3b5f-7e10-4d46-8c2b-3f8e9fab2d02"
	prioCaseP = "2d7e4c60-8f21-4e57-9d3c-4a9fa0bc3e03"
)

type prioCHCall struct{ scope, sql string }

// prioFakeCH stores one case per tenant ("" is the platform's) with one link-down
// signal on the same device name, and answers each read as the row policy would:
// tenant_id = tenant_scope, or every row at __all__.
func prioFakeCH(t *testing.T) *[]prioCHCall {
	t.Helper()
	owners := map[string]string{prioCaseA: "acme", prioCaseB: "beta", prioCaseP: ""}
	var mu sync.Mutex
	calls := &[]prioCHCall{}
	visible := func(scope, tenant string) bool { return scope == "__all__" || scope == tenant }
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		q, scope := string(b), r.URL.Query().Get("tenant_scope")
		mu.Lock()
		*calls = append(*calls, prioCHCall{scope, q})
		mu.Unlock()
		var data []map[string]any
		for id, tenant := range owners {
			if !visible(scope, tenant) || (!strings.Contains(q, "corr_current") && !strings.Contains(q, id) &&
				!strings.Contains(q, "FROM netops.corr_signals AS s")) {
				continue
			}
			switch {
			case strings.Contains(q, "FROM netops.corr_current"):
				data = append(data, map[string]any{"case_id": id, "tenant_id": tenant, "case_version": "3", "case_written": "2026-12-19T12:00:00.000Z"})
			case strings.Contains(q, "FROM netops.corr_objects"):
				data = append(data, map[string]any{"version": 3, "tenant_id": tenant, "state": "open", "merged_into": "",
					"window_start": "2026-12-19T12:00:00Z", "window_end": "2026-12-19T12:05:00Z", "trigger_signal": "s-" + id})
			case strings.Contains(q, "max(archived_version)"):
				data = append(data, map[string]any{"av": 1})
			case strings.Contains(q, "FROM netops.corr_signals_archive AS a"):
				data = append(data, map[string]any{"signal_id": "s-" + id, "ts_iso": "2026-12-19 12:00:00", "kind": "link_state_change",
					"modality_class": "control_plane", "entity_type": "interface", "entity_id": "core1:Gi1", "severity": "high",
					"attrs": `{"link_cause":"oper","tenant":"` + tenant + `"}`})
			case strings.Contains(q, "FROM netops.corr_signals AS s") && strings.Contains(q, "tenant_id = '"+tenant+"'"):
				// Each tenant's core1:Gi1 came back at a different time; only the
				// platform's came back at all.
				if tenant == "" {
					data = append(data, map[string]any{"kind": "link_state_change_clear", "modality_class": "control_plane",
						"entity_type": "interface", "entity_id": "core1:Gi1", "severity": "info", "attrs": "{}", "seen_at": "2026-12-19 12:30:00"})
				}
			}
		}
		out, _ := json.Marshal(map[string]any{"meta": []any{}, "data": data, "rows": len(data)})
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("CLICKHOUSE_URL", srv.URL)
	t.Setenv("CLICKHOUSE_PASSWORD", "")
	return calls
}

func TestPriorityCasesAreListedAcrossTenantsAndReadInTheOwnersScope(t *testing.T) {
	calls := prioFakeCH(t)
	s := &server{}
	cases, err := priorityeval.NewCases(s.priorityCaseReads(), 0)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	subs, truncated, err := cases.Open(ctx)
	if err != nil || truncated || len(subs) != 3 {
		t.Fatalf("listed %+v truncated=%v err=%v", subs, truncated, err)
	}
	for _, c := range *calls {
		if strings.Contains(c.sql, "corr_current") {
			for _, must := range []string{"state = 'open'", "merged_into IS NULL", "chaos_fixture = ''", "debug_excluded = 0"} {
				if !strings.Contains(c.sql, must) {
					t.Errorf("listing lacks %q", must)
				}
			}
			if strings.Contains(c.sql, "window_start") {
				t.Error("listing has a time window: a long outage would drop out while still open")
			}
		}
	}
	for _, sub := range subs {
		*calls = (*calls)[:0]
		facts, err := cases.Facts(ctx, sub)
		faults := facts.Faults
		if err != nil || len(faults) != 1 {
			t.Fatalf("%s/%s: faults %+v err=%v", sub.Tenant, sub.Ref.ID, faults, err)
		}
		want := sub.Tenant
		if want == "" {
			want = "__all__" // the platform's rows are visible only to the cross scope
		}
		for _, c := range *calls {
			if c.scope != want {
				t.Errorf("%q case read at scope %q", sub.Tenant, c.scope)
			}
			if strings.Contains(c.sql, "FROM netops.corr_signals AS s") && !strings.Contains(c.sql, "tenant_id = '"+sub.Tenant+"'") {
				t.Errorf("%q later-recovery read does not name its owner: %s", sub.Tenant, c.sql)
			}
		}
		// Same device name in every tenant; only the platform's recovered.
		if faults[0].Recovered != (sub.Tenant == "") {
			t.Errorf("%q case recovered=%v: another tenant's recovery was taken", sub.Tenant, faults[0].Recovered)
		}
	}
}

func TestPriorityCaseReadRefusesAnotherTenantsCase(t *testing.T) {
	prioFakeCH(t)
	s := &server{}
	ctx := context.Background()
	// acme's case named as beta's: beta's scope cannot see it.
	if _, err := s.priorityCaseSlice(ctx, "beta", prioCaseA); err == nil {
		t.Fatal("beta's scope read acme's case")
	}
	// The platform scope sees acme's case, but the case is not the platform's.
	if _, err := s.priorityCaseSlice(ctx, "", prioCaseA); err == nil || !strings.Contains(err.Error(), "another tenant") {
		t.Fatalf("a tenant's case was taken as the platform's: %v", err)
	}
}

// The role questions are answered from the case owner's own devices only: the same
// fixture the role-index restriction test uses (acme, globex and a platform device).
func TestPriorityRolesAreTheOwnersDevicesOnly(t *testing.T) {
	f := newRestrictedMapFixture(t)
	ctx := t.Context()
	has := func(m map[string]priorityeval.DeviceRole, k string) bool { _, ok := m[k]; return ok }

	acme, err := f.s.priorityRoles(ctx, f.acme)
	if err != nil || acme["acme-core"].Role != topology.DevRoleCoreRouter {
		t.Fatalf("acme's own core router not classified: %v %v", acme, err)
	}
	for _, k := range []string{"globex-core", "stack-jump"} {
		if has(acme, k) {
			t.Errorf("acme's priority facts include %q", k)
		}
	}
	platform, err := f.s.priorityRoles(ctx, "")
	if err != nil || platform["stack-jump"].Role != topology.DevRoleWANEdge {
		t.Fatalf("the platform's own device not classified: %v %v", platform, err)
	}
	for _, k := range []string{"acme-core", "globex-core"} {
		if has(platform, k) {
			t.Errorf("a platform case's facts include tenant device %q", k)
		}
	}
	// The operator-visibility restriction is about what an operator may read; the
	// tenant's own case is still assessed from its own devices.
	f.restrictAcme()
	if again, _ := f.s.priorityRoles(ctx, f.acme); again["acme-core"].Role != topology.DevRoleCoreRouter {
		t.Errorf("a restricted tenant's own case lost its facts: %v", again)
	}
	if c := priorityFactClaims(""); c.Role != RoleReadOnly || isPlatformOwner(c) {
		t.Errorf("the fact principal is not a read-only tenant principal: %+v", c)
	}
	// The WAN read's metric scope is the tenant's own: the same filter an acme
	// user gets, never the cross-tenant (unfiltered) one.
	got, user := f.s.metricsScopeFiltersFor(priorityFactClaims(f.acme)), f.s.metricsScopeFiltersFor(f.acmeUser())
	if len(got) == 0 || strings.Join(got, ",") != strings.Join(user, ",") {
		t.Errorf("acme's fact metric scope %v, want acme's own %v", got, user)
	}
	if strings.Contains(strings.Join(got, ","), f.globex) {
		t.Errorf("acme's fact metric scope names globex: %v", got)
	}
}

// The session facts are read with the owner's metric filter, and a failed read
// fails the whole read (no partial "every session is down").
func TestPrioritySessionsAreReadInTheOwnersMetricScope(t *testing.T) {
	f := newRestrictedMapFixture(t)
	var mu sync.Mutex
	var seen [][]string
	fail := false
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm() // best-effort: the query string is what is asserted
		mu.Lock()
		seen = append(seen, r.Form["extra_filters[]"])
		bad := fail
		mu.Unlock()
		q := r.Form.Get("query")
		if bad && strings.Contains(q, "device_omp_peers") {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		res := `[]`
		switch {
		case strings.Contains(q, "device_bgp_peer_state"):
			res = `[{"metric":{"device":"ACME-CORE","peer":"10.0.0.1"},"value":[0,"1"]},{"metric":{"device":"acme-core","peer":"10.0.0.2"},"value":[0,"6"]}]`
		case strings.Contains(q, "device_sdwan_bfd_peers"):
			res = `[{"metric":{"device":"acme-edge","state":"up"},"value":[0,"2"]},{"metric":{"device":"acme-edge","state":"not_up"},"value":[0,"1"]}]`
		case strings.Contains(q, "device_omp_peers"):
			res = `[{"metric":{"device":"acme-edge","state":"up"},"value":[0,"0"]},{"metric":{"device":"acme-edge","state":"not_up"},"value":[0,"2"]}]`
		}
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":`+res+`}}`) // best-effort: test writer
	}))
	defer vm.Close()
	t.Setenv("VICTORIA_URL", vm.URL)

	got, err := f.s.prioritySessions(t.Context(), f.acme)
	if err != nil {
		t.Fatal(err)
	}
	core, edge := got["acme-core"], got["acme-edge"]
	if core.BGP["10.0.0.1"] != 1 || core.BGP["10.0.0.2"] != 6 {
		t.Errorf("BGP sessions not keyed by the lowercased device: %+v", got)
	}
	if !edge.HasTunnels || edge.TunnelsUp != 2 || edge.TunnelsDown != 1 || !edge.HasControllers || edge.ControllersUp != 0 || edge.ControllersDown != 2 {
		t.Errorf("tunnel and controller counts: %+v", edge)
	}
	want := strings.Join(f.s.metricsScopeFiltersFor(f.acmeUser()), ",")
	mu.Lock()
	for _, fl := range seen {
		if strings.Join(fl, ",") != want || want == "" {
			t.Errorf("a session read used filter %v, want acme's own %q", fl, want)
		}
	}
	fail = true
	mu.Unlock()
	if m, err := f.s.prioritySessions(t.Context(), f.acme); err == nil || m != nil {
		t.Errorf("a failed read returned a partial result: %v %v", m, err)
	}
}

// pagedIncidents records the listing queries and serves pages of n rows.
type pagedIncidents struct {
	fakeIncidents
	n       int
	queries []IncidentQuery
	tenants []string
}

func (p *pagedIncidents) List(_ context.Context, tenant string, cross bool, q IncidentQuery) ([]Incident, error) {
	p.queries = append(p.queries, q)
	p.tenants = append(p.tenants, fmt.Sprintf("%s/%v", tenant, cross))
	var out []Incident
	for i := q.Offset; i < p.n && len(out) < q.Limit; i++ {
		out = append(out, Incident{ID: fmt.Sprintf("inc-%04d", i), TenantID: "t" + fmt.Sprint(i%2), SourceType: "alert", SourceID: "DeviceUnreachable", DeviceID: "dev"})
	}
	return out, nil
}

// Alert-born incidents: the listing pages past the store's 500-row page, asks
// only for active alert incidents of the assessed rules, and stops at the cap;
// "answering now" is read in the incident tenant's own metric scope.
func TestPriorityIncidentsListingAndAnsweringScope(t *testing.T) {
	f := newRestrictedMapFixture(t)
	p := &pagedIncidents{n: 5000}
	f.s.incidents = p
	rows, err := f.s.priorityActiveIncidents(t.Context(), priorityeval.AlertRules(), 1000)
	if err != nil || len(rows) != 1500 || len(p.queries) != 3 {
		t.Fatalf("listed %d rows in %d pages (%v), want three pages, stopping once past the cap of 1000", len(rows), len(p.queries), err)
	}
	for i, q := range p.queries {
		if q.SourceType != "alert" || !q.Active || strings.Join(q.SourceIDs, ",") != "DeviceUnreachable,SiteCollectionLost" ||
			q.Limit != 500 || q.Offset != i*500 || p.tenants[i] != "/true" {
			t.Errorf("page %d: %+v as %s", i, q, p.tenants[i])
		}
	}
	p.queries, p.n = nil, 20
	if rows, _ := f.s.priorityActiveIncidents(t.Context(), priorityeval.AlertRules(), 1000); len(rows) != 20 || len(p.queries) != 1 {
		t.Errorf("a short listing took %d pages for %d rows", len(p.queries), len(rows))
	}

	var seen [][]string
	vm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm() // best-effort: the query string is what is asserted
		seen = append(seen, r.Form["extra_filters[]"])
		if !strings.Contains(r.Form.Get("query"), `collector_target_up{collector!="netconf"}`) {
			t.Errorf("answering query %q", r.Form.Get("query"))
		}
		_, _ = io.WriteString(w, `{"status":"success","data":{"resultType":"vector","result":[`+ // best-effort: test writer
			`{"metric":{"device":"ACME-CORE"},"value":[0,"1"]},{"metric":{"device":"acme-edge"},"value":[0,"0"]}]}}`)
	}))
	defer vm.Close()
	t.Setenv("VICTORIA_URL", vm.URL)
	ans, err := f.s.priorityAnswering(t.Context(), f.acme)
	if err != nil || !ans["acme-core"] || ans["acme-edge"] {
		t.Fatalf("answering %v %v", ans, err)
	}
	want := strings.Join(f.s.metricsScopeFiltersFor(f.acmeUser()), ",")
	if len(seen) != 1 || want == "" || strings.Join(seen[0], ",") != want {
		t.Errorf("answering read with filter %v, want acme's own %q", seen, want)
	}
}
