// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package ticketing

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"
)

var resolveAt = time.Date(2026, 12, 20, 15, 4, 0, 0, time.UTC)

func opResolve(reason, verification string) OperatorResolve {
	return OperatorResolve{Actor: "user:ana", Reason: reason, Verification: verification, At: resolveAt}
}

func TestOperatorResolveValidate(t *testing.T) {
	cases := []struct {
		name string
		in   OperatorResolve
		want error
	}{
		{"valid", opResolve("ISP confirmed the repair", VerificationServiceRestored), nil},
		{"no reason", opResolve("", VerificationNotVerified), ErrResolveReasonRequired},
		{"blank reason", opResolve(" \t\n ", VerificationNotVerified), ErrResolveReasonRequired},
		{"control characters only", opResolve("\x00\x07", VerificationNotVerified), ErrResolveReasonRequired},
		{"unknown verification", opResolve("x", "recovered"), ErrResolveVerification},
		{"no verification", opResolve("x", ""), ErrResolveVerification},
		{"the system is not a person", OperatorResolve{Actor: "system", Reason: "x", Verification: VerificationNotVerified, At: resolveAt}, ErrResolveActor},
		{"no actor", OperatorResolve{Reason: "x", Verification: VerificationNotVerified, At: resolveAt}, ErrResolveActor},
		{"an actor with spaces", OperatorResolve{Actor: "user:ana smith", Reason: "x", Verification: VerificationNotVerified, At: resolveAt}, ErrResolveActor},
	}
	for _, c := range cases {
		_, err := c.in.Validate()
		if !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := (OperatorResolve{Actor: "user:ana", Reason: "x", Verification: VerificationNotVerified}).Validate(); err == nil {
		t.Error("a resolve without a time must be refused")
	}
	o, err := opResolve("line one\nline\x1b[31m two  "+strings.Repeat("é", 600), VerificationNotVerified).Validate()
	if err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(o.Reason, "\n\x1b") || len([]rune(o.Reason)) != MaxResolveReason || !strings.HasPrefix(o.Reason, "line one line [31m two é") {
		t.Errorf("reason must be one bounded line without control characters: %q", o.Reason[:40])
	}
}

// The note is the operator's statement in their name; it never claims a
// Correlix measurement, and each verification reads differently.
func TestOperatorResolveText(t *testing.T) {
	seen := map[string]bool{}
	for _, v := range []string{VerificationServiceRestored, VerificationComponentRecovered, VerificationNotVerified} {
		o, _ := opResolve("ISP confirmed the repair", v).Validate()
		s := o.Text()
		if !strings.Contains(s, "Resolved by ana at 2026-12-20 15:04 UTC.") || !strings.Contains(s, "Reason: ISP confirmed the repair") ||
			!strings.HasSuffix(s, "Correlix did not measure this recovery.") {
			t.Errorf("%s: %q", v, s)
		}
		if seen[s] {
			t.Errorf("%s reads like another verification", v)
		}
		seen[s] = true
	}
	o, _ := opResolve("r", VerificationComponentRecovered).Validate()
	if !strings.Contains(o.Text(), "service restoration was not verified") {
		t.Errorf("component recovery must say service was not verified: %q", o.Text())
	}
}

// A person's resolve is queued once, audited at once in their name, and
// delivered with their note to every destination kind.
func TestOperatorResolveQueuesAuditsAndDelivers(t *testing.T) {
	for _, system := range []string{"pagerduty", "servicenow", "jira"} {
		r := newCloseRig(t)
		r.link("t_a", corrA, system, "open")
		l, _, err := r.store.GetLink(context.Background(), "t_a", false, corrA, system)
		if err != nil {
			t.Fatal(err)
		}
		req := opResolve("ISP confirmed the repair", VerificationServiceRestored)
		ok, err := EnqueueOperatorResolve(context.Background(), r.store, l, req)
		if err != nil || !ok {
			t.Fatalf("%s: enqueue = %v, %v", system, ok, err)
		}
		again, err := EnqueueOperatorResolve(context.Background(), r.store, l, req)
		if err != nil || again {
			t.Fatalf("%s: a repeat must not queue a second resolve: %v, %v", system, again, err)
		}
		r.drain(resolveAt)
		a := r.adapters[system]
		if a.resolves != 1 || len(a.resolved) != 1 || !strings.Contains(a.resolved[0], "Resolved by ana") {
			t.Errorf("%s: delivered %d resolves %q", system, a.resolves, a.resolved)
		}
		if st := r.linkStatus("t_a", corrA, system); st != "resolved" {
			t.Errorf("%s: link %q, want resolved", system, st)
		}
		rows, _, err := r.store.ListAudit(context.Background(), "t_a", false, corrA, MaxPage, 0)
		if err != nil {
			t.Fatal(err)
		}
		var requested, delivered, already int
		for _, e := range rows {
			if e.Actor != "user:ana" || e.Basis != ResolutionBasisOperator || e.Reason != "ISP confirmed the repair" {
				t.Errorf("%s: every row of a person's resolve names them, the basis and the reason: %+v", system, e)
			}
			switch {
			case e.Action == AuditActionResolveRequested && e.Result == "queued":
				requested++
				if !e.At.Equal(resolveAt) {
					t.Errorf("%s: the request row carries the request time: %v", system, e.At)
				}
			case e.Action == AuditActionResolveRequested && e.Result == "already_queued":
				already++
			case e.Action == ActionResolve && e.Result == "ok":
				delivered++
			}
		}
		if requested != 1 || already != 1 || delivered != 1 {
			t.Errorf("%s: requested=%d already=%d delivered=%d in %+v", system, requested, already, delivered, rows)
		}
	}
}

// Nothing to resolve: a link that is not live, or an invalid request, queues
// nothing and writes nothing.
func TestOperatorResolveRefusals(t *testing.T) {
	for _, st := range []string{"resolved", "pending", "failed"} {
		r := newCloseRig(t)
		r.link("t_a", corrA, "pagerduty", st)
		l, _, _ := r.store.GetLink(context.Background(), "t_a", false, corrA, "pagerduty")
		if _, err := EnqueueOperatorResolve(context.Background(), r.store, l, opResolve("x", VerificationNotVerified)); !errors.Is(err, ErrResolveNotLive) {
			t.Errorf("%s link: err %v, want ErrResolveNotLive", st, err)
		}
		if n := len(r.outbox("t_a")); n != 0 {
			t.Errorf("%s link: %d items queued", st, n)
		}
	}
	r := newCloseRig(t)
	r.link("t_a", corrA, "pagerduty", "open")
	l, _, _ := r.store.GetLink(context.Background(), "t_a", false, corrA, "pagerduty")
	if _, err := EnqueueOperatorResolve(context.Background(), r.store, l, opResolve("", VerificationNotVerified)); !errors.Is(err, ErrResolveReasonRequired) {
		t.Errorf("err %v", err)
	}
	rows, _, _ := r.store.ListAudit(context.Background(), "t_a", false, corrA, MaxPage, 0)
	if len(r.outbox("t_a")) != 0 || len(rows) != 0 {
		t.Errorf("a refused request leaves no trace in the outbox or the trail: %d, %d", len(r.outbox("t_a")), len(rows))
	}
}

// The audit vocabulary is closed and the reason bounded whatever the caller.
func TestAuditBasisAndReasonBounds(t *testing.T) {
	for in, want := range map[string]string{"operator": "operator", "recovery_validated": "recovery_validated", "quiesced": "", "": ""} {
		if got := auditBasis(in); got != want {
			t.Errorf("auditBasis(%q) = %q", in, got)
		}
	}
	if n := len([]rune(boundReason(strings.Repeat("a", 2000)))); n != MaxResolveReason {
		t.Errorf("bound = %d", n)
	}
	// Provenance only for a resolve: any other action is the system's.
	it := OutboxItem{Action: "add_work_note", Payload: map[string]any{ResolutionBasisKey: ResolutionBasisOperator, "actor": "user:ana", "reason": "x"}}
	if a, b, _ := resolveProvenance(it); a != "system" || b != "" {
		t.Errorf("a work note is never attributed to a person through a resolve payload: %q %q", a, b)
	}
	it.Action = ActionResolve
	it.Payload[ResolutionBasisKey] = ResolutionBasisRecoveryValidated
	if a, b, rs := resolveProvenance(it); a != "system" || b != ResolutionBasisRecoveryValidated || rs != "" {
		t.Errorf("a validated recovery is the system's, with no reason: %q %q %q", a, b, rs)
	}
}
