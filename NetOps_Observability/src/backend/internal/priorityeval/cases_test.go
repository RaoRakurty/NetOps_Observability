// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	cp "netops/backend/internal/casepriority"
	ps "netops/backend/internal/prioritystore"
	"netops/backend/internal/rca"
)

const caseID = "0b5c2a4e-6d0f-4c35-9b1a-2f7d8e9a1c01"

func linkSig(entity, ts string, attached bool, attrs string) map[string]any {
	return map[string]any{"kind": "link_state_change", "modality_class": "control_plane", "entity_type": "interface",
		"entity_id": entity, "severity": "high", "ts": ts, "attached": attached, "attrs": attrs}
}

func linkClear(entity, ts string) map[string]any {
	return map[string]any{"kind": "link_state_change_clear", "modality_class": "control_plane", "entity_type": "interface",
		"entity_id": entity, "severity": "info", "ts": ts, "clear_ts": ts, "attached": false}
}

type caseFixture struct {
	meta      map[string]map[string]any
	open      []OpenCase
	openErr   error
	slices    map[string][]map[string]any
	later     map[string][]map[string]any
	sliceErr  error
	readAs    []string
	planned   map[string]bool // device → covered
	plannedAs []string
}

// faultsOf is the faults half of a source's facts.
func faultsOf(g Gatherer, s Subject) ([]cp.Fault, error) {
	f, err := g.Facts(context.Background(), s)
	return f.Faults, err
}

func (f *caseFixture) reads() CaseReads {
	return CaseReads{
		OpenCases: func(_ context.Context, limit int) ([]OpenCase, error) {
			if f.openErr != nil {
				return nil, f.openErr
			}
			if len(f.open) > limit+1 {
				return f.open[:limit+1], nil
			}
			return f.open, nil
		},
		Slice: func(_ context.Context, tenant, id string) (CaseSlice, error) {
			f.readAs = append(f.readAs, tenant+"/"+id)
			if f.sliceErr != nil {
				return CaseSlice{}, f.sliceErr
			}
			return CaseSlice{Meta: f.meta[id], Signals: f.slices[id], Later: f.later[id]}, nil
		},
		Planned: func(context.Context) func(string, string, time.Time) bool {
			return func(tenant, device string, _ time.Time) bool {
				f.plannedAs = append(f.plannedAs, tenant+"/"+device)
				return f.planned[device]
			}
		},
	}
}

func TestNewCasesNeedsBothReads(t *testing.T) {
	if _, err := NewCases(CaseReads{}, 0); err == nil {
		t.Fatal("a case source without reads was built")
	}
}

func TestOpenNamesEveryCaseAndCountsTruncation(t *testing.T) {
	f := &caseFixture{open: []OpenCase{{"acme", "a", "1"}, {"beta", "b", "2"}, {"acme", "c", "3"}}}
	c, err := NewCases(f.reads(), 2)
	if err != nil {
		t.Fatal(err)
	}
	subs, truncated, err := c.Open(context.Background())
	if err != nil || !truncated || len(subs) != 2 {
		t.Fatalf("subs=%v truncated=%v err=%v", subs, truncated, err)
	}
	if subs[1].Tenant != "beta" || subs[1].Ref != (ps.Subject{Kind: ps.KindCase, ID: "b"}) || subs[1].Version != "2" {
		t.Fatalf("subject %+v", subs[1])
	}
	f.openErr = errors.New("clickhouse down")
	if _, _, err := c.Open(context.Background()); err == nil {
		t.Fatal("a failed listing was reported as no cases")
	}
}

func TestFaultsReadTheSliceInTheCasesOwnTenant(t *testing.T) {
	f := &caseFixture{slices: map[string][]map[string]any{caseID: {
		linkSig("r1:Gi1", "2026-12-19 12:00:00", true, ""),
		linkSig("r1:Gi2", "2026-12-19 12:00:01", true, ""),
		linkClear("r1:Gi1", "2026-12-19 12:05:00"),
		linkSig("r9:Gi9", "2026-12-19 12:00:02", false, ""), // in the window, not the case's
	}}}
	c, _ := NewCases(f.reads(), 0)
	got, err := faultsOf(c, caseSubject("acme", caseID))
	if err != nil {
		t.Fatal(err)
	}
	if len(f.readAs) != 1 || f.readAs[0] != "acme/"+caseID {
		t.Fatalf("slice read as %v", f.readAs)
	}
	if len(got) != 2 {
		t.Fatalf("faults %+v", got)
	}
	rec := map[string]bool{}
	for _, flt := range got {
		rec[flt.Where] = flt.Recovered
		if flt.Kind != "link_state_change" || len(flt.Answers) != 0 || flt.OperatorShut || flt.Inferred {
			t.Fatalf("fault states more than the slice establishes: %+v", flt)
		}
	}
	if !rec["r1:Gi1"] || rec["r1:Gi2"] {
		t.Fatalf("recovery per fault %v", rec)
	}
}

func TestAFailedSliceReadIsAnError(t *testing.T) {
	f := &caseFixture{sliceErr: errors.New("timeout")}
	c, _ := NewCases(f.reads(), 0)
	if _, err := faultsOf(c, caseSubject("acme", caseID)); err == nil {
		t.Fatal("a failed slice read gave faults")
	}
	if _, err := faultsOf(c, Subject{Tenant: "acme", Ref: ps.Subject{Kind: ps.KindIncident, ID: "x"}}); err == nil {
		t.Fatal("an incident was read as a case")
	}
}

func TestOperatorShutNeedsEveryObservationToSaySo(t *testing.T) {
	admin := `{"link_cause":"admin"}`
	for name, tc := range map[string]struct {
		sigs []map[string]any
		want bool
	}{
		"all admin":        {[]map[string]any{linkSig("r1:Gi1", "2026-12-19 12:00:00", true, admin), linkSig("r1:Gi1", "2026-12-19 12:01:00", true, admin)}, true},
		"one not stated":   {[]map[string]any{linkSig("r1:Gi1", "2026-12-19 12:00:00", true, admin), linkSig("r1:Gi1", "2026-12-19 12:01:00", true, "")}, false},
		"operational":      {[]map[string]any{linkSig("r1:Gi1", "2026-12-19 12:00:00", true, `{"link_cause":"oper"}`)}, false},
		"unreadable attrs": {[]map[string]any{linkSig("r1:Gi1", "2026-12-19 12:00:00", true, `{"link_cause":`)}, false},
	} {
		f := &caseFixture{slices: map[string][]map[string]any{caseID: tc.sigs}}
		c, _ := NewCases(f.reads(), 0)
		got, err := faultsOf(c, caseSubject("acme", caseID))
		if err != nil || len(got) != 1 || got[0].OperatorShut != tc.want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestPlannedNeedsAWindowOverEveryObservationsDevice(t *testing.T) {
	sigs := []map[string]any{linkSig("r1:Gi1", "2026-12-19 12:00:00", true, ""), linkSig("r1:Gi1", "2026-12-19 12:01:00", true, "")}
	f := &caseFixture{slices: map[string][]map[string]any{caseID: sigs}, planned: map[string]bool{"r1": true}}
	c, _ := NewCases(f.reads(), 0)
	got, _ := faultsOf(c, caseSubject("acme", caseID))
	if len(got) != 1 || !got[0].Planned {
		t.Fatalf("covered fault not planned: %+v", got)
	}
	for _, as := range f.plannedAs {
		if as != "acme/r1" {
			t.Fatalf("window looked up as %q", as)
		}
	}
	f.planned = nil
	if got, _ := faultsOf(c, caseSubject("acme", caseID)); got[0].Planned {
		t.Fatal("planned with no window")
	}
	noDevice := linkSig("", "2026-12-19 12:00:00", true, "")
	noDevice["entity_type"], noDevice["entity_id"] = "link", "r1:Gi1<->r2:Gi1"
	f.slices[caseID], f.planned = []map[string]any{noDevice}, map[string]bool{"r1": true}
	if got, _ := faultsOf(c, caseSubject("acme", caseID)); len(got) != 1 || got[0].Planned {
		t.Fatalf("a fault naming no device was planned: %+v", got)
	}
	c2, _ := NewCases(CaseReads{OpenCases: f.reads().OpenCases, Slice: f.reads().Slice}, 0)
	f.slices[caseID] = sigs
	if got, _ := faultsOf(c2, caseSubject("acme", caseID)); got[0].Planned {
		t.Fatal("planned with no window source")
	}
}

func TestTheCaseSourceDrivesTheEvaluator(t *testing.T) {
	f := &caseFixture{
		open:   []OpenCase{{"acme", caseID, "7"}},
		slices: map[string][]map[string]any{caseID: {linkSig("r1:Gi1", "2026-12-19 12:00:00", true, "")}},
	}
	c, _ := NewCases(f.reads(), 0)
	st, clk := newStore(t), newClock()
	ev := evaluator(t, c, c, st, clk, Config{})
	rep := ev.Tick(context.Background())
	if rep.Listed != 1 || rep.Assessed != 1 || rep.Written["level_changed"] != 1 {
		t.Fatalf("report %+v", rep)
	}
	// A link down with nothing else known: the rules name what is open rather than guess.
	if got := level(t, st.Store, "acme", caseID); got == cp.NotAssessed {
		t.Fatal("no level written")
	}
}

func roleSig(device string) map[string]any {
	s := linkSig(device+":Gi1", "2026-12-19 12:00:00", true, "")
	return s
}

func TestRoleFactsAnswerOnlyWhatTheRoleSettles(t *testing.T) {
	for _, tc := range []struct {
		role, conf string
		want       cp.Answers
	}{
		{"core_router", "strong", cp.Answers{cp.CoreOrHub: true, cp.DistributionDevice: false}},
		{"dc_wan_edge", "medium", cp.Answers{cp.CoreOrHub: true, cp.DistributionDevice: false, cp.WANEdgeDevice: true}},
		// A WAN edge may be a hub's: whether it is one stays open.
		{"wan_edge", "strong", cp.Answers{cp.DistributionDevice: false, cp.WANEdgeDevice: true}},
		{"access_switch", "strong", cp.Answers{cp.CoreOrHub: false, cp.DistributionDevice: false, cp.WANEdgeDevice: false}},
		{"distribution_switch", "strong", cp.Answers{cp.CoreOrHub: false, cp.DistributionDevice: true, cp.WANEdgeDevice: false}},
		{"firewall", "strong", cp.Answers{cp.DistributionDevice: false}},
		{"core_router", "weak", nil},
	} {
		_, got := roleFacts([]map[string]any{roleSig("R1")}, map[string]DeviceRole{"r1": {tc.role, tc.conf}})
		if len(got) != len(tc.want) {
			t.Errorf("%s/%s: %v, want %v", tc.role, tc.conf, got, tc.want)
			continue
		}
		for q, v := range tc.want {
			if a, ok := got[q]; !ok || a != v {
				t.Errorf("%s/%s: %s = %v (set %v), want %v", tc.role, tc.conf, q, a, ok, v)
			}
		}
	}
}

func TestRoleFactsNeedOneKnownDevice(t *testing.T) {
	roles := map[string]DeviceRole{"r1": {"core_router", "strong"}, "r2": {"core_router", "strong"}}
	if _, a := roleFacts([]map[string]any{roleSig("r9")}, roles); a != nil {
		t.Errorf("an unindexed device was answered: %v", a)
	}
	if _, a := roleFacts([]map[string]any{roleSig("r1"), roleSig("r2")}, roles); a != nil {
		t.Errorf("a fault over two devices was answered: %v", a)
	}
	link := linkSig("", "2026-12-19 12:00:00", true, "")
	link["entity_type"], link["entity_id"] = "link", "r1:Gi1<->r2:Gi1"
	if _, a := roleFacts([]map[string]any{link}, roles); a != nil {
		t.Errorf("a fault naming no device was answered: %v", a)
	}
}

func TestRolesAreReadOncePerTenantAndAFailureLeavesQuestionsOpen(t *testing.T) {
	f := &caseFixture{slices: map[string][]map[string]any{caseID: {roleSig("r1")}}}
	reads, fail := map[string]int{}, true
	r := f.reads()
	r.Roles = func(_ context.Context, tenant string) (map[string]DeviceRole, error) {
		reads[tenant]++
		if fail {
			return nil, errors.New("inventory unavailable")
		}
		return map[string]DeviceRole{"r1": {"access_switch", "strong"}}, nil
	}
	c, _ := NewCases(r, 0)
	clk := newClock()
	c.now = clk.now
	got, err := faultsOf(c, caseSubject("acme", caseID))
	if err != nil || len(got[0].Answers) != 0 {
		t.Fatalf("a failed role read answered questions: %+v %v", got, err)
	}
	fail = false
	got, _ = faultsOf(c, caseSubject("acme", caseID))
	if reads["acme"] != 1 || len(got[0].Answers) != 0 {
		t.Fatalf("the failure was retried inside the same tick: reads=%d answers=%v", reads["acme"], got[0].Answers)
	}
	clk.advance(time.Minute)
	got, _ = faultsOf(c, caseSubject("acme", caseID))
	if reads["acme"] != 2 || got[0].Answers[cp.CoreOrHub] != false || got[0].Role != "access_switch" {
		t.Fatalf("roles not re-read after the TTL: reads=%d %+v", reads["acme"], got[0])
	}
	if _, ok := got[0].Answers[cp.CoreOrHub]; !ok {
		t.Fatal("core_or_hub not answered for an access switch")
	}
	if _, err := faultsOf(c, caseSubject("beta", caseID)); err != nil {
		t.Fatal(err)
	}
	if reads["beta"] != 1 {
		t.Fatal("one tenant's roles were reused for another")
	}
	var b strings.Builder
	if err := c.WriteMetrics(&b); err != nil || !strings.Contains(b.String(), `source="roles"} 1`) {
		t.Fatalf("role read failure not counted: %s %v", b.String(), err)
	}
}

func TestTheDeviceRoleMovesTheLevel(t *testing.T) {
	down := map[string]any{"kind": "controller_device_unreachable", "modality_class": "control_plane", "entity_type": "device",
		"entity_id": "r1", "severity": "crit", "ts": "2026-12-19 12:00:00", "attached": true}
	level := func(role string) cp.Result {
		f := &caseFixture{slices: map[string][]map[string]any{caseID: {down}}}
		r := f.reads()
		r.Roles = func(context.Context, string) (map[string]DeviceRole, error) {
			return map[string]DeviceRole{"r1": {role, "strong"}}, nil
		}
		c, _ := NewCases(r, 0)
		faults, err := faultsOf(c, caseSubject("acme", caseID))
		if err != nil {
			t.Fatal(err)
		}
		return cp.Assess(faults)
	}
	// A core router down could be P1 (it is when no second device does its job);
	// an access switch down is settled at P2. Without the role both are open.
	core, access, unknown := level("core_router"), level("access_switch"), level("unknown_role")
	if core.CouldBe != cp.P1 {
		t.Errorf("core router down: could be %v, want P1 (%s)", core.CouldBe, core.Reason)
	}
	if access.Level != cp.P2 || len(access.Unknowns) != 0 {
		t.Errorf("access switch down: %v with %d open questions, want a settled P2 (%s)", access.Level, len(access.Unknowns), access.Reason)
	}
	if len(unknown.Unknowns) <= len(core.Unknowns) {
		t.Errorf("an unclassified device has no more open questions (%d) than a known core router (%d)", len(unknown.Unknowns), len(core.Unknowns))
	}
}

// The impact of a case is the report's own (rca.CaseImpactOf), read from the
// same slice; an incident with no case behind it states none.
func TestFactsCarryTheMeasuredImpact(t *testing.T) {
	down := map[string]any{"kind": "link_state_change", "modality_class": "control_plane", "entity_type": "interface", "entity_id": "r1:Gi1",
		"severity": "crit", "ts": "2026-12-19 10:00:00", "attached": true}
	lb := map[string]any{"kind": "lb_5xx", "modality_class": "device_telemetry", "entity_type": "app", "entity_id": "crm",
		"severity": "high", "ts": "2026-12-19 10:01:00", "attached": true}
	f := &caseFixture{slices: map[string][]map[string]any{caseID: {down}}, meta: map[string]map[string]any{caseID: {"verdict_tier": "suspected"}}}
	c, err := NewCases(f.reads(), 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := c.Facts(context.Background(), caseSubject("acme", caseID))
	if err != nil || got.Impact.Overall != rca.ImpactNotObservable {
		t.Fatalf("a link fault alone states impact %+v (%v)", got.Impact, err)
	}
	f.slices[caseID] = []map[string]any{down, lb}
	got, err = c.Facts(context.Background(), caseSubject("acme", caseID))
	if err != nil || got.Impact.RealUser != rca.ImpactDetected {
		t.Fatalf("errors in real traffic state %+v (%v)", got.Impact, err)
	}
}
