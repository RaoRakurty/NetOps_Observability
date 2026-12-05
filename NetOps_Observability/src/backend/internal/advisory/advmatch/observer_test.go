// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

// observer_test.go — the write hook reports each committed change once, per
// tenant, with the row it replaced; never an unchanged row; never a pass whose
// writes failed.

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

type obsRec struct {
	mu  sync.Mutex
	got map[string][]Change
}

func (o *obsRec) fn(_ context.Context, tenant string, ch []Change) {
	o.mu.Lock()
	defer o.mu.Unlock()
	o.got[tenant] = append(o.got[tenant], ch...)
}

func (o *obsRec) take() map[string][]Change {
	o.mu.Lock()
	defer o.mu.Unlock()
	g := o.got
	o.got = map[string][]Change{}
	return g
}

type failingApply struct{ Store }

func (f failingApply) Apply(context.Context, string, []Match) error { return errors.New("pg down") }

func TestObserverSeesCommittedChangesOnly(t *testing.T) {
	ctx := context.Background()
	st := NewFileStore(filepath.Join(t.TempDir(), "m.json"))
	fa := &fakeAssessor{stamp: "s1", by: map[string]Verdict{
		"17.3.2": {State: VerdictAffected, Candidates: []Candidate{cand("sa-1", 9.8)}},
	}}
	devs := []Device{
		{ID: "r1", TenantID: "acme", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"},
		{ID: "r2", TenantID: "globex", Vendor: "cisco", Product: "IOS-XE", Version: "17.3.2"},
	}
	rec := &obsRec{got: map[string][]Change{}}
	now := t0
	e, err := NewEvaluator(Deps{Store: st, Assessors: []Assessor{fa}, Devices: func() []Device { return devs },
		Now: func() time.Time { now = now.Add(time.Minute); return now }, Observer: rec.fn})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	got := rec.take()
	if len(got) != 2 || len(got["acme"]) != 1 || len(got["globex"]) != 1 {
		t.Fatalf("first pass changes = %+v", got)
	}
	c := got["acme"][0]
	if c.Before != nil || c.After == nil || c.After.TenantID != "acme" || !c.After.Critical || c.After.State != StateAffectedExposureNotChecked {
		t.Fatalf("new row change = %+v", c)
	}
	// Nothing changed: nothing reported.
	fa.stamp = "s2"
	if _, err := e.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	if got := rec.take(); len(got) != 0 {
		t.Fatalf("an unchanged row was reported: %+v", got)
	}
	// acme upgrades: one change, with the row it replaced.
	devs[0].Version = "17.9.9"
	if _, err := e.Pass(ctx); err != nil {
		t.Fatal(err)
	}
	got = rec.take()
	if len(got) != 1 || len(got["acme"]) != 1 {
		t.Fatalf("upgrade changes = %+v", got)
	}
	c = got["acme"][0]
	if c.Before == nil || c.Before.State != StateAffectedExposureNotChecked || c.After.State != StateNotAffected {
		t.Fatalf("upgrade change = %+v", c)
	}
	// A failed write reports nothing.
	e.deps.Store = failingApply{st}
	devs[1].Version = "17.9.9"
	if _, err := e.Pass(ctx); err == nil {
		t.Fatal("a failed apply must fail the pass")
	}
	if got := rec.take(); len(got) != 0 {
		t.Fatalf("an uncommitted change was reported: %+v", got)
	}
}

func TestChangesForPairsRemovals(t *testing.T) {
	m := Match{TenantID: "acme", DeviceID: "r1", Source: "s", AdvisoryID: "a"}
	ch := changesFor(map[string][]Match{"r1": {m}}, nil, []Key{m.Key(), {TenantID: "acme", DeviceID: "zz"}})
	if len(ch) != 1 || ch[0].After != nil || ch[0].Before == nil || ch[0].Before.AdvisoryID != "a" {
		t.Fatalf("removal = %+v", ch)
	}
	if changesFor(nil, nil, nil) != nil {
		t.Fatal("no change, no report")
	}
}
