// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package prioritystore

// conformance_test.go — one behaviour, both stores. The kv store runs it here;
// pg_integration_test.go runs it against a real Postgres as a NOBYPASSRLS role.

import (
	"context"
	"errors"
	"testing"
	"time"

	"netops/backend/internal/casepriority"
	"netops/backend/internal/prioritypolicy"
	"netops/backend/internal/rca"
)

var t0 = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

func auto(level casepriority.Level, reason string, at time.Time) Auto {
	res := casepriority.Result{
		Level: level, Class: casepriority.LinkDown, State: casepriority.Lost, Width: casepriority.Site,
		Role: "wan_edge", Where: "branch-12 Gi0/0", Reason: reason,
	}
	return FromResult(res, prioritypolicy.Decide(res, rca.ImpactStates{}), "r1", at)
}

func choice(level casepriority.Level, by string, at time.Time) Choice {
	return Choice{Level: level, By: by, Reason: "customer escalation", At: at}
}

func runConformance(t *testing.T, newStore func(t *testing.T) Store) {
	ctx := context.Background()
	c1 := Subject{Kind: KindCase, ID: "0b5c2a4e-6d0f-4c35-9b1a-2f7d8e9a1c01"}
	c2 := Subject{Kind: KindIncident, ID: "inc-42"}

	t.Run("record creates, changes and refreshes", func(t *testing.T) {
		s := newStore(t)
		r, changed, err := s.Record(ctx, "acme", c1, auto(casepriority.P3, "one link down", t0))
		if err != nil || !changed || r.Revision != 1 || r.Effective() != casepriority.P3 || r.TenantID != "acme" {
			t.Fatalf("first record: %+v changed=%v err=%v", r, changed, err)
		}
		r, changed, err = s.Record(ctx, "acme", c1, auto(casepriority.P3, "one link down, still", t0.Add(time.Minute)))
		if err != nil || changed || r.Revision != 1 || r.Auto.Reason != "one link down, still" || !r.Updated.Equal(t0.Add(time.Minute)) {
			t.Fatalf("same level must refresh without a revision: %+v changed=%v err=%v", r, changed, err)
		}
		r, changed, err = s.Record(ctx, "acme", c1, auto(casepriority.P1, "both links down", t0.Add(2*time.Minute)))
		if err != nil || !changed || r.Revision != 2 || r.Effective() != casepriority.P1 {
			t.Fatalf("level change: %+v changed=%v err=%v", r, changed, err)
		}
		if r.Auto.Result.Where != "branch-12 Gi0/0" || r.Auto.Result.Class != casepriority.LinkDown || r.Auto.RulesRev != "r1" {
			t.Fatalf("the result did not round-trip: %+v", r.Auto)
		}
		h, err := s.History(ctx, "acme", false, c1)
		if err != nil || len(h) != 2 || h[0].To != casepriority.P1 || h[0].From != casepriority.P3 || h[1].From != casepriority.NotAssessed || h[0].Source != SourceAuto {
			t.Fatalf("history: %+v %v", h, err)
		}
		if h[0].Class != "link_down" || h[0].Role != "wan_edge" || h[0].Width != "site" {
			t.Fatalf("the learning cell is not recorded: %+v", h[0])
		}
	})

	t.Run("the business priority is stored beside the technical level", func(t *testing.T) {
		s := newStore(t)
		a := auto(casepriority.P1, "both links down", t0)
		if _, _, err := s.Record(ctx, "acme", c1, a); err != nil {
			t.Fatal(err)
		}
		r, ok, err := s.Get(ctx, "acme", false, c1)
		if err != nil || !ok || r.Auto.Business != a.Business || !r.Auto.Business.Held || r.Auto.Business.Level != casepriority.P2 {
			t.Fatalf("business: %+v, want %+v (%v)", r.Auto.Business, a.Business, err)
		}
		if r.Effective() != casepriority.P1 {
			t.Fatalf("the shadow decision changed the level surfaces show: %s", r.Effective())
		}
		// Another tenant sees neither level.
		if _, ok, err := s.Get(ctx, "globex", false, c1); err != nil || ok {
			t.Fatalf("globex reads acme's priority: ok=%v err=%v", ok, err)
		}
		bad := a
		bad.Business.Basis = "guessed"
		if _, _, err := s.Record(ctx, "acme", c1, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("an unknown impact basis was stored: %v", err)
		}
		bad = a
		bad.Business.Rev = ""
		if _, _, err := s.Record(ctx, "acme", c1, bad); !errors.Is(err, ErrInvalid) {
			t.Fatalf("a decision without its policy revision was stored: %v", err)
		}
	})

	t.Run("a later evaluation never overwrites a person", func(t *testing.T) {
		s := newStore(t)
		r, _, err := s.Record(ctx, "acme", c1, auto(casepriority.P3, "one link down", t0))
		if err != nil {
			t.Fatal(err)
		}
		r, err = s.Set(ctx, "acme", c1, choice(casepriority.P2, "ana", t0.Add(time.Minute)), r.Revision)
		if err != nil || r.Effective() != casepriority.P2 || r.AutoWhenSet != casepriority.P3 || r.Set.By != "ana" || r.Revision != 2 {
			t.Fatalf("set: %+v %v", r, err)
		}
		r, changed, err := s.Record(ctx, "acme", c1, auto(casepriority.P1, "both links down", t0.Add(2*time.Minute)))
		if err != nil || !changed {
			t.Fatalf("record after set: %v %v", changed, err)
		}
		if r.Set == nil || r.Set.Level != casepriority.P2 || r.Set.By != "ana" || r.Set.Reason != "customer escalation" || r.AutoWhenSet != casepriority.P3 {
			t.Fatalf("the evaluator changed the person's choice: %+v", r)
		}
		if r.Effective() != casepriority.P2 || r.Auto.Level != casepriority.P1 {
			t.Fatalf("effective must stay the person's while auto moves on: %+v", r)
		}
		// The person's write names the revision they saw: the evaluator moved it.
		if _, err := s.Set(ctx, "acme", c1, choice(casepriority.P4, "ana", t0.Add(3*time.Minute)), 2); !errors.Is(err, ErrStale) {
			t.Fatalf("stale set: %v", err)
		}
		r, err = s.Clear(ctx, "acme", c1, "ben", t0.Add(4*time.Minute), r.Revision)
		if err != nil || r.Set != nil || r.Effective() != casepriority.P1 || r.AutoWhenSet != casepriority.NotAssessed {
			t.Fatalf("clear: %+v %v", r, err)
		}
		h, err := s.History(ctx, "acme", false, c1)
		if err != nil || len(h) != 4 {
			t.Fatalf("history: %+v %v", h, err)
		}
		if h[0].Source != SourcePerson || h[0].Actor != "ben" || h[0].From != casepriority.P2 || h[0].To != casepriority.P1 {
			t.Fatalf("clear history: %+v", h[0])
		}
		if h[2].Source != SourcePerson || h[2].Actor != "ana" || h[2].From != casepriority.P3 || h[2].To != casepriority.P2 || h[2].Auto != casepriority.P3 || h[2].Reason != "customer escalation" {
			t.Fatalf("set history: %+v", h[2])
		}
	})

	t.Run("set before any evaluation, then clear", func(t *testing.T) {
		s := newStore(t)
		if _, err := s.Set(ctx, "acme", c2, choice(casepriority.P1, "ana", t0), 1); !errors.Is(err, ErrStale) {
			t.Fatalf("a new subject is revision 0: %v", err)
		}
		r, err := s.Set(ctx, "acme", c2, choice(casepriority.P1, "ana", t0), 0)
		if err != nil || r.Effective() != casepriority.P1 || r.Auto.Level != casepriority.NotAssessed || r.Revision != 1 {
			t.Fatalf("set on a new subject: %+v %v", r, err)
		}
		r, changed, err := s.Record(ctx, "acme", c2, auto(casepriority.NotAssessed, "No rule covers this event.", t0.Add(time.Minute)))
		if err != nil || !changed || r.Effective() != casepriority.P1 {
			t.Fatalf("first evaluation after a set: %+v %v %v", r, changed, err)
		}
		if _, err := s.Clear(ctx, "acme", Subject{Kind: KindCase, ID: "nope"}, "ana", t0, 0); !errors.Is(err, ErrNotFound) {
			t.Fatalf("clear of nothing: %v", err)
		}
		cleared, err := s.Clear(ctx, "acme", c2, "ana", t0.Add(2*time.Minute), r.Revision)
		if err != nil || cleared.Set != nil {
			t.Fatalf("clear: %+v %v", cleared, err)
		}
		again, err := s.Clear(ctx, "acme", c2, "ana", t0.Add(3*time.Minute), cleared.Revision)
		if err != nil || again.Revision != cleared.Revision {
			t.Fatalf("clearing an automatic row is a no-op: %+v %v", again, err)
		}
	})

	t.Run("tenants never see each other", func(t *testing.T) {
		s := newStore(t)
		if _, _, err := s.Record(ctx, "acme", c1, auto(casepriority.P1, "acme's", t0)); err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.Record(ctx, "globex", c1, auto(casepriority.P4, "globex's", t0)); err != nil {
			t.Fatal(err)
		}
		r, ok, err := s.Get(ctx, "acme", false, c1)
		if err != nil || !ok || r.Auto.Reason != "acme's" {
			t.Fatalf("own row: %+v %v %v", r, ok, err)
		}
		if _, ok, err := s.Get(ctx, "initech", false, c1); err != nil || ok {
			t.Fatalf("a third tenant read a row: %v %v", ok, err)
		}
		// The same subject id under another tenant is another row: a set, clear
		// or stale check on one never touches the other.
		if _, err := s.Set(ctx, "globex", c1, choice(casepriority.P2, "gil", t0.Add(time.Minute)), 1); err != nil {
			t.Fatal(err)
		}
		if r, _, _ := s.Get(ctx, "acme", false, c1); r.Set != nil || r.Revision != 1 {
			t.Fatalf("globex's choice reached acme: %+v", r)
		}
		if h, _ := s.History(ctx, "acme", false, c1); len(h) != 1 || h[0].TenantID != "acme" {
			t.Fatalf("acme's history holds another tenant's change: %+v", h)
		}
		if _, err := s.Clear(ctx, "initech", c1, "x", t0, 1); !errors.Is(err, ErrNotFound) {
			t.Fatalf("a clear in another tenant must find nothing: %v", err)
		}
		rows, err := s.List(ctx, "acme", false, []Subject{c1, c2})
		if err != nil || len(rows) != 1 || rows[0].TenantID != "acme" {
			t.Fatalf("scoped list: %+v %v", rows, err)
		}
		all, err := s.List(ctx, "", true, []Subject{c1})
		if err != nil || len(all) != 2 {
			t.Fatalf("the platform operator reads both: %+v %v", all, err)
		}
		if h, err := s.History(ctx, "", true, c1); err != nil || len(h) != 3 {
			t.Fatalf("cross history: %+v %v", h, err)
		}
	})

	t.Run("platform realm and spelling", func(t *testing.T) {
		s := newStore(t)
		if _, _, err := s.Record(ctx, "", c1, auto(casepriority.P2, "platform", t0)); err != nil {
			t.Fatal(err)
		}
		r, ok, err := s.Get(ctx, "GLOBAL", false, c1)
		if err != nil || !ok || r.TenantID != "global" {
			t.Fatalf("'' and GLOBAL are the platform realm: %+v %v %v", r, ok, err)
		}
		if _, _, err := s.Record(ctx, " ACME ", c1, auto(casepriority.P2, "x", t0)); err != nil {
			t.Fatal(err)
		}
		if _, ok, _ := s.Get(ctx, "acme", false, c1); !ok {
			t.Fatal("tenant ids are case-insensitive")
		}
	})

	t.Run("refuses bad input", func(t *testing.T) {
		s := newStore(t)
		bad := []struct {
			name string
			call func() error
		}{
			{"cross marker tenant", func() error { _, _, err := s.Record(ctx, "*", c1, auto(casepriority.P1, "x", t0)); return err }},
			{"internal tenant", func() error { _, _, err := s.Record(ctx, "__all__", c1, auto(casepriority.P1, "x", t0)); return err }},
			{"bad kind", func() error {
				_, _, err := s.Record(ctx, "acme", Subject{Kind: "alert", ID: "1"}, auto(casepriority.P1, "x", t0))
				return err
			}},
			{"quote in id", func() error {
				_, _, err := s.Record(ctx, "acme", Subject{Kind: KindCase, ID: "a'b"}, auto(casepriority.P1, "x", t0))
				return err
			}},
			{"path in id", func() error {
				_, _, err := s.Record(ctx, "acme", Subject{Kind: KindCase, ID: "../x"}, auto(casepriority.P1, "x", t0))
				return err
			}},
			{"level 5", func() error {
				a := auto(casepriority.P1, "x", t0)
				a.Level, a.Result.Level = 5, 5
				_, _, err := s.Record(ctx, "acme", c1, a)
				return err
			}},
			{"level differs from result", func() error {
				a := auto(casepriority.P1, "x", t0)
				a.Level = casepriority.P2
				_, _, err := s.Record(ctx, "acme", c1, a)
				return err
			}},
			{"no time", func() error {
				_, _, err := s.Record(ctx, "acme", c1, auto(casepriority.P1, "x", time.Time{}))
				return err
			}},
			{"person sets not assessed", func() error {
				_, err := s.Set(ctx, "acme", c1, choice(casepriority.NotAssessed, "ana", t0), 0)
				return err
			}},
			{"anonymous set", func() error { _, err := s.Set(ctx, "acme", c1, choice(casepriority.P1, " ", t0), 0); return err }},
			{"long reason", func() error {
				c := choice(casepriority.P1, "ana", t0)
				c.Reason = string(make([]byte, MaxPersonReason+1))
				_, err := s.Set(ctx, "acme", c1, c, 0)
				return err
			}},
			{"NUL in reason", func() error {
				c := choice(casepriority.P1, "ana", t0)
				c.Reason = "a\x00b"
				_, err := s.Set(ctx, "acme", c1, c, 0)
				return err
			}},
			{"anonymous clear", func() error { _, err := s.Clear(ctx, "acme", c1, "", t0, 0); return err }},
			{"too many subjects", func() error {
				many := make([]Subject, maxListSubjects+1)
				for i := range many {
					many[i] = c1
				}
				_, err := s.List(ctx, "acme", false, many)
				return err
			}},
		}
		for _, b := range bad {
			if err := b.call(); !errors.Is(err, ErrInvalid) {
				t.Errorf("%s: %v, want ErrInvalid", b.name, err)
			}
		}
		if rows, err := s.List(ctx, "", true, []Subject{c1}); err != nil || len(rows) != 0 {
			t.Fatalf("a refused write stored something: %+v %v", rows, err)
		}
	})
}
