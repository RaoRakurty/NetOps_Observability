// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package priorityeval

import (
	"context"
	"errors"
	"testing"
	"time"

	cp "netops/backend/internal/casepriority"
	ps "netops/backend/internal/prioritystore"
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
	open      []OpenCase
	openErr   error
	slices    map[string][]map[string]any
	later     map[string][]map[string]any
	sliceErr  error
	readAs    []string
	planned   map[string]bool // device → covered
	plannedAs []string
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
		Slice: func(_ context.Context, tenant, id string) ([]map[string]any, []map[string]any, error) {
			f.readAs = append(f.readAs, tenant+"/"+id)
			if f.sliceErr != nil {
				return nil, nil, f.sliceErr
			}
			return f.slices[id], f.later[id], nil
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
	got, err := c.Faults(context.Background(), caseSubject("acme", caseID))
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
	if _, err := c.Faults(context.Background(), caseSubject("acme", caseID)); err == nil {
		t.Fatal("a failed slice read gave faults")
	}
	if _, err := c.Faults(context.Background(), Subject{Tenant: "acme", Ref: ps.Subject{Kind: ps.KindIncident, ID: "x"}}); err == nil {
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
		got, err := c.Faults(context.Background(), caseSubject("acme", caseID))
		if err != nil || len(got) != 1 || got[0].OperatorShut != tc.want {
			t.Errorf("%s: %+v %v", name, got, err)
		}
	}
}

func TestPlannedNeedsAWindowOverEveryObservationsDevice(t *testing.T) {
	sigs := []map[string]any{linkSig("r1:Gi1", "2026-12-19 12:00:00", true, ""), linkSig("r1:Gi1", "2026-12-19 12:01:00", true, "")}
	f := &caseFixture{slices: map[string][]map[string]any{caseID: sigs}, planned: map[string]bool{"r1": true}}
	c, _ := NewCases(f.reads(), 0)
	got, _ := c.Faults(context.Background(), caseSubject("acme", caseID))
	if len(got) != 1 || !got[0].Planned {
		t.Fatalf("covered fault not planned: %+v", got)
	}
	for _, as := range f.plannedAs {
		if as != "acme/r1" {
			t.Fatalf("window looked up as %q", as)
		}
	}
	f.planned = nil
	if got, _ := c.Faults(context.Background(), caseSubject("acme", caseID)); got[0].Planned {
		t.Fatal("planned with no window")
	}
	noDevice := linkSig("", "2026-12-19 12:00:00", true, "")
	noDevice["entity_type"], noDevice["entity_id"] = "link", "r1:Gi1<->r2:Gi1"
	f.slices[caseID], f.planned = []map[string]any{noDevice}, map[string]bool{"r1": true}
	if got, _ := c.Faults(context.Background(), caseSubject("acme", caseID)); len(got) != 1 || got[0].Planned {
		t.Fatalf("a fault naming no device was planned: %+v", got)
	}
	c2, _ := NewCases(CaseReads{OpenCases: f.reads().OpenCases, Slice: f.reads().Slice}, 0)
	f.slices[caseID] = sigs
	if got, _ := c2.Faults(context.Background(), caseSubject("acme", caseID)); got[0].Planned {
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
