// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package backend

// ticketing_close_sweep_test.go — the integrator half of owner O11 (close a
// filed ticket's loop when its root cause closes): the corr_current state
// read, the settle-window knob, and the facts projection that keeps a closed
// object from ever creating or updating a ticket. The decision and lifecycle
// themselves are proven in internal/ticketing/close_test.go.

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"netops/backend/internal/ticketing"
)

func TestReadCorrObjectStates(t *testing.T) {
	var gotScope, gotSQL, gotTag string
	calls := 0
	rows := func(_ context.Context, scope, sql string, comment ...string) ([]map[string]any, error) {
		calls++
		gotScope, gotSQL = scope, sql
		if len(comment) > 0 {
			gotTag = comment[0]
		}
		return []map[string]any{
			{"cid": "aaaaaaaa-0000-4000-8000-000000000001", "tenant_id": "t-a", "state": "closed",
				"merged_into": "", "changed_at": "2026-12-01 10:00:00.250"},
			{"cid": "bbbbbbbb-0000-4000-8000-000000000002", "tenant_id": "", "state": "Merged",
				"merged_into": "cccccccc-0000-4000-8000-000000000003", "changed_at": "2026-12-01 09:00:00"},
			{"cid": "not-a-uuid", "tenant_id": "t-a", "state": "closed"},
		}, nil
	}
	ids := []string{"aaaaaaaa-0000-4000-8000-000000000001", "bbbbbbbb-0000-4000-8000-000000000002", "x') OR 1=1 --"}
	got, err := readCorrObjectStates(context.Background(), rows, ids)
	if err != nil {
		t.Fatal(err)
	}
	if gotScope != "__all__" || gotTag != "worker:ticketing-close" {
		t.Fatalf("scope=%q tag=%q", gotScope, gotTag)
	}
	if strings.Contains(gotSQL, "OR 1=1") || strings.Contains(gotSQL, "AS correlation_id") || !strings.Contains(gotSQL, "corr_current FINAL") ||
		!strings.Contains(gotSQL, "'aaaaaaaa-0000-4000-8000-000000000001','bbbbbbbb-0000-4000-8000-000000000002'") {
		t.Fatalf("sql = %s", gotSQL)
	}
	a := got["aaaaaaaa-0000-4000-8000-000000000001"]
	if !a.Found || a.Tenant != "t-a" || a.State != "closed" || !a.ChangedAt.Equal(time.Date(2026, 12, 1, 10, 0, 0, 250e6, time.UTC)) {
		t.Fatalf("a = %+v", a)
	}
	b := got["bbbbbbbb-0000-4000-8000-000000000002"]
	if b.State != "merged" || b.MergedInto != "cccccccc-0000-4000-8000-000000000003" || b.Tenant != "" {
		t.Fatalf("b = %+v", b)
	}
	if _, ok := got["not-a-uuid"]; ok || len(got) != 2 {
		t.Fatalf("a malformed row was adopted: %+v", got)
	}

	// Nothing valid to ask → no query at all.
	calls = 0
	if got, err := readCorrObjectStates(context.Background(), rows, []string{"nope"}); err != nil || len(got) != 0 || calls != 0 {
		t.Fatalf("invalid-only ids: got=%v err=%v calls=%d", got, err, calls)
	}
	// A failed read is an error, never an empty answer.
	fail := func(context.Context, string, string, ...string) ([]map[string]any, error) {
		return nil, errors.New("clickhouse down")
	}
	if _, err := readCorrObjectStates(context.Background(), fail, ids[:1]); err == nil {
		t.Fatal("a failed read must be returned")
	}
}

func TestCloseSettleFromEnv(t *testing.T) {
	for v, want := range map[string]time.Duration{
		"":      ticketing.DefaultCloseSettle,
		"30m":   30 * time.Minute,
		"0s":    0,
		"bogus": ticketing.DefaultCloseSettle,
		"-1m":   ticketing.DefaultCloseSettle,
		"48h":   ticketing.DefaultCloseSettle,
	} {
		t.Setenv("RCA_TICKETING_CLOSE_SETTLE", v)
		if got := closeSettleFromEnv(); got != want {
			t.Errorf("%q → %s, want %s", v, got, want)
		}
	}
}

// The sweeper wires its close pass; without a server it is dormant (no reader).
func TestTicketSweeperWiresTheClosePass(t *testing.T) {
	sw := newTicketSweeper(nil, ticketing.NewMemStore())
	if sw.closer == nil {
		t.Fatal("the close pass is not wired")
	}
	if n, err := sw.closer.Tick(context.Background(), time.Now()); n != 0 || err != nil {
		t.Fatalf("a server-less close pass must be dormant: n=%d err=%v", n, err)
	}
}

// A closed or merged object's facts carry its state, so the sweep never
// creates or updates a ticket for it — its one remaining action is the close.
func TestClosedObjectNeverCreatesOrUpdates(t *testing.T) {
	now := time.Date(2026, 6, 27, 10, 11, 0, 0, time.UTC)
	policy := ticketing.DefaultIncidentPolicy("t_a")
	view := sampleView()
	for _, state := range []string{"closed", "merged"} {
		facts := buildCorrTicketFacts(testMeta(state, "confirmed", "sig", nil), nil, view)
		if facts.ObjectState != state {
			t.Fatalf("facts.ObjectState = %q, want %q", facts.ObjectState, state)
		}
		f := confirmedCustomerFacts()
		f.ObjectState = state
		if act := decideSweepAction(func() rcaPathView { return view }, f, policy, nil, "", now, nil); act.Kind != "" {
			t.Fatalf("%s object: %q, want nothing", state, act.Kind)
		}
		stale := &ticketing.Link{TenantID: "t_a", CorrObjectID: view.CorrObjectID, ExternalSystem: "servicenow",
			Status: "open", LastPayloadHash: "deadbeefdeadbeef"}
		if act := decideSweepAction(func() rcaPathView { return view }, f, policy, stale, "", now, nil); act.Kind != "" {
			t.Fatalf("%s object with an open ticket: %q, want no update", state, act.Kind)
		}
	}
	open := confirmedCustomerFacts()
	open.ObjectState = "open"
	if act := decideSweepAction(func() rcaPathView { return view }, open, policy, nil, "", now, nil); act.Kind != "create" {
		t.Fatalf("an open object must still create: %q", act.Kind)
	}
}
