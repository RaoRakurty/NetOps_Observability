// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package secnotify

import (
	"context"
	"sort"
	"sync"
	"time"
)

// MemStore is the in-process store: the file-backend deployment's answer
// (state survives until a restart; an open episode may then notify once more)
// and the tests'. Keyed by tenant first, so a scoped call can only ever see its
// own tenant's map.
type MemStore struct {
	mu      sync.Mutex
	eps     map[string]map[string]Episode
	tenants map[string]TenantState
}

var _ Store = (*MemStore)(nil)

// NewMemStore builds an empty store.
func NewMemStore() *MemStore {
	return &MemStore{eps: map[string]map[string]Episode{}, tenants: map[string]TenantState{}}
}

func cloneEpisode(e Episode) Episode {
	e.Details = append([]string(nil), e.Details...)
	e.Flips = append([]time.Time(nil), e.Flips...)
	return e
}

// Get returns one episode the caller's scope can see.
func (m *MemStore) Get(_ context.Context, tenant string, cross bool, id string) (Episode, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if cross {
		for _, byID := range m.eps {
			if e, ok := byID[id]; ok {
				return cloneEpisode(e), true, nil
			}
		}
		return Episode{}, false, nil
	}
	e, ok := m.eps[tenant][id]
	if !ok {
		return Episode{}, false, nil
	}
	return cloneEpisode(e), true, nil
}

// Put writes one episode of tenant; the owner is the argument, never the row.
func (m *MemStore) Put(_ context.Context, tenant string, ep Episode) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	ep.TenantID = tenant
	if m.eps[tenant] == nil {
		m.eps[tenant] = map[string]Episode{}
	}
	m.eps[tenant][ep.ID] = cloneEpisode(ep)
	return nil
}

func matches(e Episode, f Filter) bool {
	if f.State != "" && e.State != f.State {
		return false
	}
	if f.PendingDigest && !e.PendingDigest {
		return false
	}
	if len(f.Notified) > 0 {
		hit := false
		for _, n := range f.Notified {
			if e.Notified == n {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// List returns the scope's episodes, newest first.
func (m *MemStore) List(_ context.Context, tenant string, cross bool, f Filter) ([]Episode, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []Episode{}
	add := func(byID map[string]Episode) {
		for _, e := range byID {
			if matches(e, f) {
				out = append(out, cloneEpisode(e))
			}
		}
	}
	if cross {
		for _, byID := range m.eps {
			add(byID)
		}
	} else {
		add(m.eps[tenant])
	}
	sort.Slice(out, func(i, j int) bool {
		if !out[i].LastSeenAt.Equal(out[j].LastSeenAt) {
			return out[i].LastSeenAt.After(out[j].LastSeenAt)
		}
		return out[i].ID < out[j].ID
	})
	if f.Limit > 0 && len(out) > f.Limit {
		out = out[:f.Limit]
	}
	return out, nil
}

// PruneResolved drops resolved episodes last seen before cutoff.
func (m *MemStore) PruneResolved(_ context.Context, tenant string, before time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for id, e := range m.eps[tenant] {
		if e.State == StateResolved && e.LastSeenAt.Before(before) {
			delete(m.eps[tenant], id)
			n++
		}
	}
	return n, nil
}

// TenantState returns the tenant's digest bookkeeping (zero when absent).
func (m *MemStore) TenantState(_ context.Context, tenant string) (TenantState, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.tenants[tenant], nil
}

// PutTenantState writes it.
func (m *MemStore) PutTenantState(_ context.Context, tenant string, st TenantState) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.tenants[tenant] = st
	return nil
}
