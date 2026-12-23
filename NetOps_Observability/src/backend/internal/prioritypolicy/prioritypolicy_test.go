// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package prioritypolicy

import (
	"testing"

	cp "netops/backend/internal/casepriority"
	"netops/backend/internal/rca"
)

func TestBasisOf(t *testing.T) {
	for _, c := range []struct {
		name string
		in   rca.ImpactStates
		want Basis
	}{
		{"no case behind it", rca.ImpactStates{}, NotMeasured},
		{"nothing observed", rca.ImpactStates{Synthetic: "not_observable", RealUser: "not_observable", Overall: "not_observable"}, NotMeasured},
		{"one axis clean, the other unseen", rca.ImpactStates{Synthetic: "none_detected", RealUser: "not_observable", Overall: "unknown"}, NotMeasured},
		{"both axes clean", rca.ImpactStates{Synthetic: "none_detected", RealUser: "none_detected", Overall: "none_detected"}, NoneDetected},
		{"traffic changed", rca.ImpactStates{Synthetic: "none_detected", RealUser: "indicator_detected", Overall: "indicator_detected"}, TrafficIndicator},
		{"slow check", rca.ImpactStates{Synthetic: "degraded", RealUser: "indicator_detected", Overall: "detected"}, CheckDegraded},
		{"failed check", rca.ImpactStates{Synthetic: "confirmed", RealUser: "not_observable", Overall: "detected"}, CheckFailed},
		{"real traffic failing", rca.ImpactStates{Synthetic: "confirmed", RealUser: "detected", Overall: "detected"}, RealUserDetected},
		{"real users confirmed", rca.ImpactStates{Synthetic: "none_detected", RealUser: "confirmed", Overall: "confirmed"}, RealUserConfirmed},
	} {
		if got := BasisOf(c.in); got != c.want {
			t.Errorf("%s: %s, want %s", c.name, got, c.want)
		}
	}
}

// impacts holds one ImpactStates per basis.
var impacts = map[Basis]rca.ImpactStates{
	RealUserConfirmed: {RealUser: "confirmed"},
	RealUserDetected:  {RealUser: "detected"},
	CheckFailed:       {Synthetic: "confirmed"},
	CheckDegraded:     {Synthetic: "degraded"},
	TrafficIndicator:  {RealUser: "indicator_detected"},
	NoneDetected:      {Overall: "none_detected"},
	NotMeasured:       {},
}

// The whole policy, every level by every basis: only a P1 without measured
// impact moves, it moves to P2, and nothing is ever raised.
func TestDecideEveryLevelByEveryBasis(t *testing.T) {
	for _, b := range Bases() {
		for l := cp.NotAssessed; l <= cp.P4; l++ {
			d := Decide(cp.Result{Level: l}, impacts[b])
			want, held := l, false
			if l == cp.P1 && !b.Measured() {
				want, held = cp.P2, true
			}
			if d.Level != want || d.Held != held || d.Basis != b || d.Rev != Rev || d.Reason == "" {
				t.Errorf("%s with %s: %+v, want level %s held %v", l, b, d, want, held)
			}
		}
	}
}

func TestOnlyMeasuredImpactAllowsP1(t *testing.T) {
	want := map[Basis]bool{RealUserConfirmed: true, RealUserDetected: true, CheckFailed: true}
	for _, b := range Bases() {
		if b.Measured() != want[b] {
			t.Errorf("%s: measured=%v", b, b.Measured())
		}
		if known[b] == "" {
			t.Errorf("%s has no wording", b)
		}
	}
}
