// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package rca

// rca_fault_projection_test.go — RCA claims C4: the Fault claim a narrow
// projection row may state, and the parity fixture that binds the engine's
// recorded `fault_claim` to the report's own recomputation.

import (
	"encoding/json"
	"os"
	"testing"
)

type faultParityCase struct {
	Name          string          `json:"name"`
	VerdictTier   string          `json:"verdict_tier"`
	Hypotheses    json.RawMessage `json:"hypotheses"`
	HypothesesRaw *string         `json:"hypotheses_raw"`
	Want          string          `json:"want"`
}

func loadFaultParity(t *testing.T) []faultParityCase {
	t.Helper()
	raw, err := os.ReadFile("testdata/fault_claim_parity.json")
	if err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string            `json:"version"`
		Cases   []faultParityCase `json:"cases"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != ClaimsVersion {
		t.Fatalf("parity fixture is for %q, the claim model is %q: re-derive the fixture with the new rules", doc.Version, ClaimsVersion)
	}
	if len(doc.Cases) < 15 {
		t.Fatalf("parity fixture has %d cases; it lost coverage", len(doc.Cases))
	}
	return doc.Cases
}

// TestFaultClaimParityFixture: the report's recomputation (ClaimsFromMeta)
// gives the fixture's Fault claim for every case. The engine's test reads the
// same file, so the value the engine records is the value the report computes.
func TestFaultClaimParityFixture(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range loadFaultParity(t) {
		if seen[c.Name] {
			t.Fatalf("duplicate case name %q", c.Name)
		}
		seen[c.Name] = true
		meta := map[string]any{"verdict_tier": c.VerdictTier, "state": "open"}
		switch {
		case c.HypothesesRaw != nil:
			meta["hypotheses"] = *c.HypothesesRaw
		case len(c.Hypotheses) > 0:
			meta["hypotheses"] = string(c.Hypotheses)
		}
		if got := ClaimsFromMeta(meta).Fault.State; got != c.Want {
			t.Errorf("%s: Fault %q, fixture says %q", c.Name, got, c.Want)
		}
	}
	for _, want := range []string{FaultConfirmed, FaultSuspected, FaultObserved} {
		n := 0
		for _, c := range loadFaultParity(t) {
			if c.Want == want {
				n++
			}
		}
		if n == 0 {
			t.Errorf("no fixture case expects %q", want)
		}
	}
}

// TestFaultFromProjectionFailsClosed covers every (tier, recorded) pair.
func TestFaultFromProjectionFailsClosed(t *testing.T) {
	for _, c := range []struct{ tier, recorded, want, why string }{
		{"confirmed", "confirmed", FaultConfirmed, "positive: the engine recorded the pair-backed claim"},
		{" Confirmed ", "CONFIRMED", FaultConfirmed, "case and spacing are not meaning"},
		{"confirmed", "suspected", FaultSuspected, "the floor-carried tier: recorded without a pair"},
		{"confirmed", "observed", FaultObserved, "contradicted: every explanation ruled out"},
		{"confirmed", "", FaultSuspected, "missing: a pre-C4 row never reads as a confirmed fault"},
		{"confirmed", "certain", FaultSuspected, "an unknown value is not recorded"},
		{"suspected", "confirmed", FaultSuspected, "contradictory: a recorded value never lifts above the tier"},
		{"suspected", "", FaultSuspected, "missing: the tier's own word"},
		{"suspected", "observed", FaultObserved, "negative: recorded weaker than the tier"},
		{"undetermined", "suspected", FaultSuspected, "a likely-labelled hypothesis under an undetermined tier"},
		{"undetermined", "confirmed", FaultSuspected, "contradictory: undetermined tier caps at suspected"},
		{"undetermined", "", FaultObserved, "missing under undetermined"},
		{"", "", FaultObserved, "nothing known"},
		{"bogus", "confirmed", FaultSuspected, "an unknown tier is not confirmed"},
	} {
		if got := FaultFromProjection(c.tier, c.recorded); got != c.want {
			t.Errorf("FaultFromProjection(%q, %q) = %q, want %q (%s)", c.tier, c.recorded, got, c.want, c.why)
		}
	}
}

// TestFaultFromProjectionAgreesWithTheFixture: a row whose recorded value is
// the fixture's (what the engine writes) reads back as exactly that claim.
func TestFaultFromProjectionAgreesWithTheFixture(t *testing.T) {
	for _, c := range loadFaultParity(t) {
		if got := FaultFromProjection(c.VerdictTier, c.Want); got != c.Want {
			t.Errorf("%s: projection reads %q back as %q", c.Name, c.Want, got)
		}
	}
}
