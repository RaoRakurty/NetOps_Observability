// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package prioritystore

// store_kv.go — the store for the non-Postgres backends (file, memory): one
// blob in the platform kv KEYED BY TENANT. Every read and write goes through
// the tenant's key, so a scoped call never sees another tenant's rows. A blob
// that exists but cannot be read is an error, never "no priorities", and saves
// are then refused so the unread blob is not overwritten.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"strings"
	"sync"
	"time"

	"netops/backend/internal/casepriority"
)

// KV is the injected key-value seam (platformdb.Load / platformdb.Save).
type KV struct {
	Load func(key string) ([]byte, error)
	Save func(key string, data []byte) error
	Key  string
}

type kvTenant struct {
	Rows    map[string]Row      `json:"rows"`
	Changes map[string][]Change `json:"changes"` // oldest first
}

// KVStore implements Store over KV.
type KVStore struct {
	kv KV
	mu sync.Mutex
}

var _ Store = (*KVStore)(nil)

// NewKVStore wraps the seam.
func NewKVStore(kv KV) (*KVStore, error) {
	if kv.Load == nil || kv.Save == nil || strings.TrimSpace(kv.Key) == "" {
		return nil, errors.New("prioritystore: Load, Save and Key are required")
	}
	return &KVStore{kv: kv}, nil
}

func (s *KVStore) loadAll() (map[string]*kvTenant, error) {
	all := map[string]*kvTenant{}
	b, err := s.kv.Load(s.kv.Key)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return all, nil
	case err != nil:
		return nil, fmt.Errorf("prioritystore: read: %w", err)
	case len(b) == 0:
		return all, nil
	}
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("prioritystore: decode: %w", err)
	}
	for t, kt := range all {
		if kt == nil {
			all[t] = &kvTenant{}
			kt = all[t]
		}
		if kt.Rows == nil {
			kt.Rows = map[string]Row{}
		}
		if kt.Changes == nil {
			kt.Changes = map[string][]Change{}
		}
		// A hand-edited blob cannot plant a row under another tenant's key.
		for k, r := range kt.Rows {
			if r.TenantID != t || r.Subject.key() != k {
				delete(kt.Rows, k)
			}
		}
		for k, cs := range kt.Changes {
			kept := cs[:0]
			for _, c := range cs {
				if c.TenantID == t && c.Subject.key() == k {
					kept = append(kept, c)
				}
			}
			kt.Changes[k] = kept
		}
	}
	return all, nil
}

func (s *KVStore) save(all map[string]*kvTenant) error {
	b, err := json.Marshal(all)
	if err != nil {
		return fmt.Errorf("prioritystore: encode: %w", err)
	}
	if err := s.kv.Save(s.kv.Key, b); err != nil {
		return fmt.Errorf("prioritystore: write: %w", err)
	}
	return nil
}

func tenantOf(all map[string]*kvTenant, tenant string) *kvTenant {
	kt := all[tenant]
	if kt == nil {
		kt = &kvTenant{Rows: map[string]Row{}, Changes: map[string][]Change{}}
		all[tenant] = kt
	}
	return kt
}

func (kt *kvTenant) appendChange(c Change) {
	k := c.Subject.key()
	cs := append(kt.Changes[k], c)
	if len(cs) > kvMaxChangesSubj {
		cs = cs[len(cs)-kvMaxChangesSubj:]
	}
	kt.Changes[k] = cs
}

// Record implements Store.
func (s *KVStore) Record(_ context.Context, tenant string, sub Subject, a Auto) (Row, bool, error) {
	t, err := Tenant(tenant)
	if err != nil {
		return Row{}, false, err
	}
	if err := sub.Validate(); err != nil {
		return Row{}, false, err
	}
	a.ComputedAt = a.ComputedAt.UTC()
	if err := a.validate(); err != nil {
		return Row{}, false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadAll()
	if err != nil {
		return Row{}, false, err
	}
	kt := tenantOf(all, t)
	r, exists := kt.Rows[sub.key()]
	changed := !exists || r.Auto.ComputedAt.IsZero() || r.Auto.Level != a.Level
	if !exists {
		r = Row{TenantID: t, Subject: sub}
	}
	if changed {
		kt.appendChange(autoChange(t, sub, r.Auto, a))
		r.Revision++
	}
	r.Auto = a // only the automatic part: Set and AutoWhenSet are untouched
	r.Updated = a.ComputedAt
	kt.Rows[sub.key()] = r
	if err := s.save(all); err != nil {
		return Row{}, false, err
	}
	return r, changed, nil
}

// Get implements Store.
func (s *KVStore) Get(_ context.Context, tenant string, cross bool, sub Subject) (Row, bool, error) {
	rows, err := s.read(tenant, cross, []Subject{sub})
	if err != nil || len(rows) == 0 {
		return Row{}, false, err
	}
	if !cross && len(rows) > 1 {
		return Row{}, false, errors.New("prioritystore: one subject, several rows")
	}
	return rows[0], true, nil
}

// List implements Store.
func (s *KVStore) List(_ context.Context, tenant string, cross bool, subjects []Subject) ([]Row, error) {
	return s.read(tenant, cross, subjects)
}

func (s *KVStore) read(tenant string, cross bool, subjects []Subject) ([]Row, error) {
	if err := validSubjects(subjects); err != nil {
		return nil, err
	}
	var t string
	if !cross {
		var err error
		if t, err = Tenant(tenant); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	out := []Row{}
	for tid, kt := range all {
		if !cross && tid != t {
			continue
		}
		for _, sub := range subjects {
			if r, ok := kt.Rows[sub.key()]; ok {
				out = append(out, r)
			}
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].TenantID != out[j].TenantID {
			return out[i].TenantID < out[j].TenantID
		}
		return out[i].Subject.key() < out[j].Subject.key()
	})
	return out, nil
}

// Set implements Store.
func (s *KVStore) Set(_ context.Context, tenant string, sub Subject, c Choice, revision int64) (Row, error) {
	t, err := Tenant(tenant)
	if err != nil {
		return Row{}, err
	}
	if err := sub.Validate(); err != nil {
		return Row{}, err
	}
	c.At = c.At.UTC()
	if err := c.validate(); err != nil {
		return Row{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadAll()
	if err != nil {
		return Row{}, err
	}
	kt := tenantOf(all, t)
	r, exists := kt.Rows[sub.key()]
	if !exists {
		r = Row{TenantID: t, Subject: sub}
	}
	if r.Revision != revision {
		return Row{}, ErrStale
	}
	kt.appendChange(personChange(t, sub, r, c.Level, c.By, c.Reason, c.At))
	cc := c
	r.Set = &cc
	r.AutoWhenSet = r.Auto.Level
	r.Revision++
	r.Updated = c.At
	kt.Rows[sub.key()] = r
	if err := s.save(all); err != nil {
		return Row{}, err
	}
	return r, nil
}

// Clear implements Store.
func (s *KVStore) Clear(_ context.Context, tenant string, sub Subject, by string, at time.Time, revision int64) (Row, error) {
	t, err := Tenant(tenant)
	if err != nil {
		return Row{}, err
	}
	if err := sub.Validate(); err != nil {
		return Row{}, err
	}
	if err := text(by, 256, "by"); err != nil || strings.TrimSpace(by) == "" || at.IsZero() {
		return Row{}, fmt.Errorf("%w: who cleared it, and when, are required", ErrInvalid)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadAll()
	if err != nil {
		return Row{}, err
	}
	kt := tenantOf(all, t)
	r, exists := kt.Rows[sub.key()]
	if !exists {
		return Row{}, ErrNotFound
	}
	if r.Revision != revision {
		return Row{}, ErrStale
	}
	if r.Set == nil {
		return r, nil
	}
	kt.appendChange(personChange(t, sub, r, r.Auto.Level, by, "", at))
	r.Set = nil
	r.AutoWhenSet = casepriority.NotAssessed
	r.Revision++
	r.Updated = at.UTC()
	kt.Rows[sub.key()] = r
	if err := s.save(all); err != nil {
		return Row{}, err
	}
	return r, nil
}

// History implements Store.
func (s *KVStore) History(_ context.Context, tenant string, cross bool, sub Subject) ([]Change, error) {
	if err := sub.Validate(); err != nil {
		return nil, err
	}
	var t string
	if !cross {
		var err error
		if t, err = Tenant(tenant); err != nil {
			return nil, err
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	out := []Change{}
	for tid, kt := range all {
		if !cross && tid != t {
			continue
		}
		out = append(out, kt.Changes[sub.key()]...)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].At.After(out[j].At) })
	if len(out) > MaxHistory {
		out = out[:MaxHistory]
	}
	return out, nil
}
