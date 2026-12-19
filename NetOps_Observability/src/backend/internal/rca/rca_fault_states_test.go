// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

import "testing"

func TestFaultStatesReadsEachFaultsOwnRecovery(t *testing.T) {
	const link = "link_state_change"
	got := FaultStates([]map[string]any{
		recDown(link, recA, "18:00:00"), recDown(link, recA, "18:00:30"), recDown(link, recB, "18:00:01"),
		recClear(link, recA, "18:05:00"),
	}, nil)
	if len(got) != 2 {
		t.Fatalf("%d faults, want 2: %+v", len(got), got)
	}
	byLabel := map[string]FaultState{}
	for _, f := range got {
		byLabel[f.Label] = f
	}
	if a := byLabel[recA]; !a.Recovered || a.Kind != link || len(a.Signals) != 2 {
		t.Fatalf("Gi1: %+v", a)
	}
	if b := byLabel[recB]; b.Recovered || len(b.Signals) != 1 {
		t.Fatalf("Gi2 recovered with no clear of its own: %+v", b)
	}
}

func TestFaultStatesTakesRecoveriesReadAfterTheWindow(t *testing.T) {
	const link = "link_state_change"
	in := []map[string]any{recDown(link, recA, "18:00:00")}
	if FaultStates(in, nil)[0].Recovered {
		t.Fatal("recovered with no recovery")
	}
	if !FaultStates(in, []map[string]any{recClear(link, recA, "18:30:00")})[0].Recovered {
		t.Fatal("a recovery read after the case window was ignored")
	}
}

func TestFaultStatesClaimsNothingOnEqualTimesOrAnEarlierClear(t *testing.T) {
	const link = "link_state_change"
	for name, sigs := range map[string][]map[string]any{
		"same time":     {recDown(link, recA, "18:00:00"), recClear(link, recA, "18:00:00")},
		"earlier clear": {recClear(link, recA, "17:59:00"), recDown(link, recA, "18:00:00")},
		"failed again":  {recDown(link, recA, "18:00:00"), recClear(link, recA, "18:05:00"), recDown(link, recA, "18:06:00")},
	} {
		if f := FaultStates(sigs, nil); len(f) != 1 || f[0].Recovered {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

func TestFaultStatesSkipsUnattachedAndClearOnlySlices(t *testing.T) {
	loose := recDown("link_state_change", recA, "18:00:00")
	loose["attached"] = false
	if f := FaultStates([]map[string]any{loose, recClear("link_state_change", recB, "18:01:00")}, nil); len(f) != 0 {
		t.Fatalf("faults from evidence the case does not hold: %+v", f)
	}
}
