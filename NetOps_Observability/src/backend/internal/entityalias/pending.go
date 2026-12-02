// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package entityalias

// pending.go — ONE approval rule for Iris names (owner decision O12,
// 2026-12-01): a name a person types now waits for a second administrator,
// exactly like a learned name (internal/irislearning) and a Network context
// fact (internal/orgcontext). Until then it is a PENDING name: listed for the
// workspace's administrators, never read by Iris (the resolver reads only the
// active collection, Store.C).
//
//	Propose  (infrastructure:write) ─▶ pending ─Approve (another person,
//	         administration:admin)  ─▶ active
//	                                  pending ─Decline (an admin, or the
//	         proposer withdrawing)   ─▶ gone
//
// Names approved before this rule stay active: nothing here touches Store.C
// except Approve. A single-administrator workspace keeps the platform owner as
// its second person (acting in that workspace through the tenant switcher, as
// for facts — docs/audit/INVARIANTS.md).
//
// §3a: the pending collection is default-closed per tenant like the active
// one. Every read, approve and decline is scoped to the caller's own tenant
// (never cross), so another workspace's pending name is indistinguishable
// from an absent one.

import (
	"errors"
	"fmt"
	"strings"
)

// MaxPendingPerTenant bounds the names waiting for approval in one workspace.
const MaxPendingPerTenant = 200

// Errors the HTTP layer maps onto status codes.
var (
	// ErrSelfApproval: the person who proposed a name cannot approve it.
	ErrSelfApproval = errors.New("a second administrator must approve: you proposed this name")
	// ErrPendingElse: someone else's proposal for the same name is waiting.
	ErrPendingElse = errors.New("another proposal for this name is already waiting for approval")
	// ErrPendingFull: too many names are waiting in this workspace.
	ErrPendingFull = fmt.Errorf("this workspace already has %d names waiting for approval", MaxPendingPerTenant)
	// ErrNoReview: the pending store is not wired (fail closed: no name is
	// written without its second person).
	ErrNoReview = errors.New("names cannot be proposed on this deployment: the approval store is not available")
)

// ProposeResult says what a proposal did.
type ProposeResult struct {
	Alias Alias
	// Active is true when the name already means exactly this (nothing to
	// approve); Alias is then the active name.
	Active bool
}

// Propose records a typed name as waiting for a second administrator. The
// caller stamps TenantID and CreatedBy (the proposer) from the principal and
// has already checked the entity is visible to them. Re-proposing the same
// name by the same person replaces their pending draft; another person's
// waiting draft for that name is ErrPendingElse.
func (s *Store) Propose(a Alias) (ProposeResult, error) {
	if s == nil || s.Pending == nil {
		return ProposeResult{}, ErrNoReview
	}
	if strings.TrimSpace(a.TenantID) == "" || strings.TrimSpace(a.CreatedBy) == "" {
		return ProposeResult{}, fmt.Errorf("%w: no owning tenant or proposer", ErrInvalid)
	}
	if err := s.Validate(&a); err != nil {
		return ProposeResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.C.Get(a.TenantID, false, a.Key()); ok && cur.EntityID == a.EntityID {
		return ProposeResult{Alias: cur, Active: true}, nil
	}
	if cur, ok := s.Pending.Get(a.TenantID, false, a.Key()); ok {
		if cur.CreatedBy != a.CreatedBy {
			return ProposeResult{}, ErrPendingElse
		}
	} else if len(s.Pending.All(a.TenantID, false)) >= MaxPendingPerTenant {
		return ProposeResult{}, ErrPendingFull
	}
	a.ApprovedBy, a.ApprovedAt = "", nil
	a.CreatedAt = s.now()
	if err := s.Pending.Upsert(a); err != nil {
		return ProposeResult{}, err
	}
	return ProposeResult{Alias: a}, nil
}

// ListPending returns the caller's names waiting for approval. A nil or
// unwired store has none.
func (s *Store) ListPending(tenant string, cross bool) []Alias {
	if s == nil || s.Pending == nil {
		return nil
	}
	return s.Pending.All(tenant, cross)
}

// GetPending returns one of the caller's own pending names by (type, text).
func (s *Store) GetPending(tenant, entityType, alias string) (Alias, error) {
	if s == nil || s.Pending == nil {
		return Alias{}, ErrNoReview
	}
	p, ok := s.Pending.Get(tenant, false, entityType+"|"+catalogNorm(alias))
	if !ok || p.TenantID != tenant {
		return Alias{}, ErrNotFound
	}
	return p, nil
}

// Approve is the second administrator's step: it refuses the proposer,
// re-runs every check (recheck: the approver can see the entity — nil skips
// it only for names that define their own id), writes the name as active
// (proposer kept as CreatedBy, approver stamped) and removes the pending draft.
func (s *Store) Approve(tenant, approver, entityType, alias string, recheck func(Alias) error) (Alias, error) {
	if s == nil || s.Pending == nil {
		return Alias{}, ErrNoReview
	}
	if strings.TrimSpace(approver) == "" {
		return Alias{}, fmt.Errorf("%w: no approver", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := entityType + "|" + catalogNorm(alias)
	p, ok := s.Pending.Get(tenant, false, key)
	if !ok || p.TenantID != tenant {
		return Alias{}, ErrNotFound
	}
	if p.CreatedBy == approver {
		return Alias{}, ErrSelfApproval
	}
	a := p
	if err := s.Validate(&a); err != nil {
		return Alias{}, err
	}
	if recheck != nil {
		if err := recheck(a); err != nil {
			return Alias{}, err
		}
	}
	if _, exists := s.C.Get(tenant, false, a.Key()); !exists && len(s.C.All(tenant, false)) >= MaxPerTenant {
		return Alias{}, ErrFull
	}
	now := s.now()
	a.ApprovedBy, a.ApprovedAt = approver, &now
	if err := s.C.Upsert(a); err != nil {
		return Alias{}, err
	}
	if !s.Pending.Delete(tenant, false, key) {
		// Written but the draft would linger: say so; the next approve of it
		// re-writes the same name (idempotent by key).
		return a, fmt.Errorf("the name is active, but its pending draft could not be removed")
	}
	s.changed(tenant, false)
	return a, nil
}

// Decline removes one of the caller's own pending names (an administrator's
// "no", or the proposer withdrawing it). The caller decides who may.
func (s *Store) Decline(tenant, entityType, alias string) (Alias, error) {
	if s == nil || s.Pending == nil {
		return Alias{}, ErrNoReview
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	key := entityType + "|" + catalogNorm(alias)
	p, ok := s.Pending.Get(tenant, false, key)
	if !ok || p.TenantID != tenant {
		return Alias{}, ErrNotFound
	}
	if !s.Pending.Delete(tenant, false, key) {
		return Alias{}, ErrNotFound
	}
	return p, nil
}
