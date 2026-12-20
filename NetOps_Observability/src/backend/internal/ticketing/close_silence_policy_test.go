// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

// close_silence_policy_test.go — owner governance policy 1 (2026-12-20): a
// PagerDuty page is never resolved because anomalous evidence stopped. Silence,
// window expiry and the engine's cap eviction all arrive here as the same
// "closed" object; none of them is recovery.

import (
	"context"
	"testing"
	"time"
)

// Every way an object reaches "closed" without recovery evidence — and every
// later sweep — leaves the page untouched.
func TestClosedObjectNeverResolvesAPage(t *testing.T) {
	for _, c := range []struct {
		name string
		st   ObjectState
	}{
		{"quiesced after 900 s of silence", closedAt("t_a", closeT0)},
		{"evicted by the object cap (stored as closed)", closedAt("t_a", closeT0.Add(-6*time.Hour))},
	} {
		r := newCloseRig(t)
		r.link("t_a", corrA, "pagerduty", "open")
		r.states.set(corrA, c.st)
		for _, at := range []time.Duration{DefaultCloseSettle, time.Hour, 48 * time.Hour} {
			if n := r.sweep(closeT0.Add(at)); n != 0 {
				t.Fatalf("%s: sweep at +%s enqueued %d", c.name, at, n)
			}
		}
		r.drain(closeT0)
		if pd := r.adapters["pagerduty"]; pd.resolves != 0 {
			t.Fatalf("%s: the page was resolved %d time(s)", c.name, pd.resolves)
		}
		if st := r.linkStatus("t_a", corrA, "pagerduty"); st != "open" {
			t.Fatalf("%s: link = %q, want still open", c.name, st)
		}
		if len(r.outbox("t_a")) != 0 {
			t.Fatalf("%s: outbox rows %+v", c.name, r.outbox("t_a"))
		}
	}
}

func pageResolveItem(basis any) OutboxItem {
	it := OutboxItem{TenantID: "t_a", ID: randHexID(), CorrObjectID: corrA, ExternalSystem: "pagerduty",
		Action: ActionResolve, IdempotencyKey: "pd:resolve:" + randHexID(), Status: "pending",
		Payload: map[string]any{"corr_object_id": corrA, "note": "Root cause cleared at 2026-12-01 10:00 UTC"}}
	if basis != nil {
		it.Payload[ResolutionBasisKey] = basis
	}
	return it
}

// A system resolve queued before the rule shipped (the old close sweep), or any
// resolve without an accepted basis, is refused and audited — never delivered,
// never retried. An accepted basis is still delivered: the seam the resolution
// gate and the manual resolve use.
func TestWorkerRefusesAResolveWithoutAcceptedBasis(t *testing.T) {
	cases := []struct {
		name      string
		basis     any
		delivered bool
		extra     map[string]any
	}{
		{"queued by the old close sweep (no basis)", nil, false, nil},
		{"a basis that only names silence", "quiesced", false, nil},
		{"a basis of the wrong type", true, false, nil},
		{"empty basis", "", false, nil},
		{"validated recovery", ResolutionBasisRecoveryValidated, true, nil},
		{"an operator's resolve", ResolutionBasisOperator, true, map[string]any{"actor": "user:ana", "reason": "ISP confirmed the repair"}},
		{"an operator basis with no person", ResolutionBasisOperator, false, map[string]any{"reason": "x"}},
		{"an operator basis with no reason", ResolutionBasisOperator, false, map[string]any{"actor": "user:ana", "reason": "  "}},
		{"an operator basis naming the system", ResolutionBasisOperator, false, map[string]any{"actor": "system", "reason": "x"}},
	}
	for _, c := range cases {
		r := newCloseRig(t)
		r.link("t_a", corrA, "pagerduty", "open")
		it := pageResolveItem(c.basis)
		for k, v := range c.extra {
			it.Payload[k] = v
		}
		if _, err := r.store.EnqueueOutbox(context.Background(), it); err != nil {
			t.Fatal(err)
		}
		r.drain(closeT0)
		pd := r.adapters["pagerduty"]
		if (pd.resolves == 1) != c.delivered {
			t.Errorf("%s: resolves=%d, want delivered=%v", c.name, pd.resolves, c.delivered)
		}
		wantStatus, wantResult := "open", "refused_recovery_not_verified"
		if c.delivered {
			wantStatus, wantResult = "resolved", "ok"
		}
		if st := r.linkStatus("t_a", corrA, "pagerduty"); st != wantStatus {
			t.Errorf("%s: link = %q, want %q", c.name, st, wantStatus)
		}
		rows, _, err := r.store.ListAudit(context.Background(), "t_a", false, corrA, MaxPage, 0)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range rows {
			found = found || (e.Action == ActionResolve && e.Result == wantResult)
		}
		if !found {
			t.Errorf("%s: no %q audit row in %+v", c.name, wantResult, rows)
		}
		for _, it := range r.outbox("t_a") {
			if it.Status == "retrying" || it.Status == "pending" {
				t.Errorf("%s: the item is still queued (%s) — a refusal must not retry", c.name, it.Status)
			}
		}
	}
}
