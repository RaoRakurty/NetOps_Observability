// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advmatch

// observer.go — the register's WRITE HOOK (A5, 2026-12-03): after a tenant's
// writes and removals are committed, the evaluator tells an optional Observer
// what changed, so the security notifier can alert on critical advisories
// without polling the table. It is deliberately tiny and one-way:
//
//   - called only after Apply AND Remove succeeded (a failed pass reports
//     nothing, and its retry reports the change once it lands);
//   - only for rows that actually changed (the evaluator writes on change
//     only, so an unchanged row is never re-reported);
//   - synchronously, on the evaluator's goroutine, once per tenant per pass;
//     the observer bounds its own work (the notifier does: per-call timeout,
//     bounded store) and its failure is its own — the register never depends
//     on it;
//   - each Change names the row's own (server-stamped) tenant.
//
// Nothing else in this package reads or knows about the observer.

import "context"

// Change is one committed register write: Before is the stored row (nil for a
// new row), After the written row (nil when the row was removed).
type Change struct {
	Before *Match
	After  *Match
}

// Observer receives one tenant's committed changes.
type Observer func(ctx context.Context, tenant string, changes []Change)

// changesFor pairs the committed writes and removals with the rows they
// replaced.
func changesFor(stored map[string][]Match, writes []Match, removes []Key) []Change {
	if len(writes) == 0 && len(removes) == 0 {
		return nil
	}
	prev := map[Key]Match{}
	for _, rows := range stored {
		for _, m := range rows {
			prev[m.Key()] = m
		}
	}
	out := make([]Change, 0, len(writes)+len(removes))
	for i := range writes {
		w := writes[i]
		c := Change{After: &w}
		if p, ok := prev[w.Key()]; ok {
			c.Before = &p
		}
		out = append(out, c)
	}
	for _, k := range removes {
		if p, ok := prev[k]; ok {
			out = append(out, Change{Before: &p})
		}
	}
	return out
}
