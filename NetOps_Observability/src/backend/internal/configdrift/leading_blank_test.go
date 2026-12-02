// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"context"
	"testing"
)

// A golden or previous version stored by the older normalizer (leading blank
// lines kept) is the SAME configuration as a fresh capture without them: the
// device is in sync, not drifted (live, lab cEDGE-40, 2026-12-02).
func TestOldNormalFormIsNotDrift(t *testing.T) {
	cur := cfgText("edge-01")
	stored := "\n\n\n\n" + cur
	for _, tc := range []struct {
		name string
		want string
		run  func() string
	}{
		{"golden in the old form", StateInSync, func() string {
			f := newFixture(t, nil)
			return f.eval.Observe(context.Background(), withGolden(withPrevious(event("acme", "d1", cur), cur), stored)).State
		}},
		{"previous in the old form, no golden", StateInSync, func() string {
			f := newFixture(t, nil)
			return f.eval.Observe(context.Background(), withPrevious(event("acme", "d1", cur), stored)).State
		}},
		{"a real change against an old-form golden still drifts", StateDrifted, func() string {
			f := newFixture(t, nil)
			return f.eval.Observe(context.Background(), withGolden(withPrevious(event("acme", "d1", cfgText("edge-02")), cfgText("edge-02")), stored)).State
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.run(); got != tc.want {
				t.Fatalf("state = %q, want %q", got, tc.want)
			}
		})
	}
}
