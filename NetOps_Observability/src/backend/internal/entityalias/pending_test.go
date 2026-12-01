// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package entityalias

// pending_test.go — owner O12: one approval rule for Iris names. A typed name
// waits (Propose), a different person approves it (Approve) or it is declined
// (Decline); the active names Iris reads change only on Approve.

import (
	"errors"
	"fmt"
	"testing"
	"time"

	"netops/backend/internal/nlquery/catalog"
)

func reviewStore() *Store {
	return &Store{C: newMem(), Pending: newMem(), Cat: catalog.MustLoad(),
		Now: func() time.Time { return time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC) }}
}

func dfw(tenant, by string) Alias {
	return Alias{TenantID: tenant, EntityType: "site", EntityID: "site:dfw-hq", Alias: "DFW", CreatedBy: by}
}

func TestProposeThenApproveByAnotherPerson(t *testing.T) {
	s := reviewStore()
	writes := 0
	s.OnWrite = func(string, bool) { writes++ }
	res, err := s.Propose(dfw("t-a", "alice"))
	if err != nil || res.Active || res.Alias.Norm != "dfw" {
		t.Fatalf("propose = %+v %v", res, err)
	}
	if len(s.List("t-a", false)) != 0 || len(s.ListPending("t-a", false)) != 1 || writes != 0 {
		t.Fatal("a proposal must not touch the active names (or their cache)")
	}
	if _, err := s.Approve("t-a", "alice", "site", "dfw", nil); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self-approval: %v", err)
	}
	a, err := s.Approve("t-a", "bob", "site", "  DFW ", nil)
	if err != nil || a.CreatedBy != "alice" || a.ApprovedBy != "bob" || a.ApprovedAt == nil {
		t.Fatalf("approve = %+v %v", a, err)
	}
	if got := s.List("t-a", false); len(got) != 1 || got[0].ApprovedBy != "bob" {
		t.Fatalf("active = %+v", got)
	}
	if len(s.ListPending("t-a", false)) != 0 || writes != 1 {
		t.Fatalf("pending left or cache not invalidated (writes=%d)", writes)
	}
	// The same name again is already active.
	if res, err := s.Propose(dfw("t-a", "carol")); err != nil || !res.Active {
		t.Fatalf("re-propose of an active name = %+v %v", res, err)
	}
}

func TestProposeRules(t *testing.T) {
	s := reviewStore()
	if _, err := s.Propose(Alias{TenantID: "t-a", EntityType: "site", EntityID: "site:dfw-hq", Alias: "DFW"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no proposer: %v", err)
	}
	if _, err := s.Propose(Alias{CreatedBy: "alice", EntityType: "site", EntityID: "site:dfw-hq", Alias: "DFW"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no tenant: %v", err)
	}
	if _, err := s.Propose(Alias{TenantID: "t-a", CreatedBy: "alice", EntityType: "site", EntityID: "device:x", Alias: "x"}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("bad id: %v", err)
	}
	if _, err := s.Propose(dfw("t-a", "alice")); err != nil {
		t.Fatal(err)
	}
	// The same person re-proposes (re-points) their own draft.
	re := dfw("t-a", "alice")
	re.EntityID = "site:dal-2"
	if res, err := s.Propose(re); err != nil || res.Alias.EntityID != "site:dal-2" {
		t.Fatalf("re-point own draft = %+v %v", res, err)
	}
	if _, err := s.Propose(dfw("t-a", "bob")); !errors.Is(err, ErrPendingElse) {
		t.Fatalf("someone else's draft waiting: %v", err)
	}
	if _, err := (&Store{C: newMem(), Cat: catalog.MustLoad()}).Propose(dfw("t-a", "alice")); !errors.Is(err, ErrNoReview) {
		t.Fatalf("no review store: %v", err)
	}
	var nilStore *Store
	if nilStore.ListPending("t-a", false) != nil {
		t.Fatal("a nil store has nothing pending")
	}
}

func TestPendingIsBounded(t *testing.T) {
	s := reviewStore()
	for i := 0; i < MaxPendingPerTenant; i++ {
		a := Alias{TenantID: "t-a", CreatedBy: "alice", EntityType: "site", EntityID: "site:dfw-hq", Alias: fmt.Sprintf("name %d", i)}
		if _, err := s.Propose(a); err != nil {
			t.Fatalf("%d: %v", i, err)
		}
	}
	if _, err := s.Propose(Alias{TenantID: "t-a", CreatedBy: "alice", EntityType: "site", EntityID: "site:dfw-hq", Alias: "one more"}); !errors.Is(err, ErrPendingFull) {
		t.Fatalf("over the bound: %v", err)
	}
	// Another tenant has its own bound.
	if _, err := s.Propose(dfw("t-b", "zed")); err != nil {
		t.Fatalf("tenant B: %v", err)
	}
}

func TestApproveRechecksAndDecline(t *testing.T) {
	s := reviewStore()
	if _, err := s.Propose(dfw("t-a", "alice")); err != nil {
		t.Fatal(err)
	}
	hidden := errors.New("not visible to you")
	if _, err := s.Approve("t-a", "bob", "site", "DFW", func(Alias) error { return hidden }); !errors.Is(err, hidden) {
		t.Fatalf("a failed recheck must refuse: %v", err)
	}
	if len(s.List("t-a", false)) != 0 || len(s.ListPending("t-a", false)) != 1 {
		t.Fatal("a refused approval changed something")
	}
	if _, err := s.Approve("t-a", "", "site", "DFW", nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("no approver: %v", err)
	}
	if p, err := s.GetPending("t-a", "site", "dfw"); err != nil || p.CreatedBy != "alice" {
		t.Fatalf("get pending = %+v %v", p, err)
	}
	if _, err := s.Decline("t-a", "site", "DFW"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Decline("t-a", "site", "DFW"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("decline twice: %v", err)
	}
	if _, err := s.Approve("t-a", "bob", "site", "DFW", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approve a declined name: %v", err)
	}
}

// §3a: another tenant's pending name is the same not-found as an absent one,
// for every verb.
func TestPendingIsTenantScoped(t *testing.T) {
	s := reviewStore()
	if _, err := s.Propose(dfw("t-a", "alice")); err != nil {
		t.Fatal(err)
	}
	if got := s.ListPending("t-b", false); len(got) != 0 {
		t.Fatalf("tenant B lists A's pending: %+v", got)
	}
	if _, err := s.GetPending("t-b", "site", "DFW"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("get: %v", err)
	}
	if _, err := s.Approve("t-b", "bob", "site", "DFW", nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("approve: %v", err)
	}
	if _, err := s.Decline("t-b", "site", "DFW"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("decline: %v", err)
	}
	if len(s.ListPending("t-a", false)) != 1 || len(s.List("t-b", false)) != 0 {
		t.Fatal("tenant B's attempts changed tenant A's or wrote its own")
	}
}
