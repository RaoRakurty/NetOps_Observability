// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secapi

// lows_a_test.go — review findings 3.3-08 and 3.3-09.

import (
	"context"
	"testing"
)

// 3.3-08 — THE PLATFORM VIEW OF A RULE IS DETERMINISTIC.
//
// The cross-tenant fold ASSIGNED over an unordered map, so with two tenants
// disagreeing about one rule the platform answer was whichever owner the range
// happened to visit last — it flipped between refreshes of the same page. The
// framework register beside it already folds with an explicit union and says
// so. Run enough times that Go's map ordering cannot hide the defect.
func TestRuleStatesCrossTenantFoldIsAStableUnion(t *testing.T) {
	cat := Catalog()
	if len(cat) < 1 {
		t.Fatal("empty catalog")
	}
	rule := cat[0].RuleID
	ctx := context.Background()

	for attempt := 0; attempt < 64; attempt++ {
		s := NewFileStore("")
		// acme turns it OFF, globex leaves it ON: the two disagree.
		if err := s.SetRuleStates(ctx, "acme", false, "acme", []RuleState{{RuleID: rule, Enabled: false}}); err != nil {
			t.Fatalf("acme write: %v", err)
		}
		if err := s.SetRuleStates(ctx, "globex", false, "globex", []RuleState{{RuleID: rule, Enabled: true}}); err != nil {
			t.Fatalf("globex write: %v", err)
		}
		states, err := s.RuleStates(ctx, Principal{Cross: true})
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if !states[rule] {
			t.Fatalf("attempt %d: the platform view of %q read as disabled — the fold is last-writer-wins over an unordered map, so it flips between refreshes",
				attempt, rule)
		}
	}

	// A scoped caller is unaffected: only one owner is visible to it.
	s := NewFileStore("")
	if err := s.SetRuleStates(ctx, "acme", false, "acme", []RuleState{{RuleID: rule, Enabled: false}}); err != nil {
		t.Fatalf("acme write: %v", err)
	}
	states, err := s.RuleStates(ctx, Principal{Tenant: "acme"})
	if err != nil {
		t.Fatalf("read: %v", err)
	}
	if states[rule] {
		t.Fatal("the union changed what a tenant sees of its OWN override")
	}
}
