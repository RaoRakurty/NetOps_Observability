// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package alertcontacts

// store.go — the kv store for the non-Postgres backends (file, memory): one
// blob in the platform kv holding every tenant's list KEYED BY TENANT, and
// every read and write goes through that key, so a scoped call never returns
// or touches another tenant's rows. A blob that exists but cannot be read is an
// error (never "empty": an empty list is "notify nobody", the 2026-09-02
// lesson), and saves are then refused so the unread blob is never overwritten.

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
)

// KV is the injected key-value seam (platformdb.Load / platformdb.Save).
type KV struct {
	Load func(key string) ([]byte, error)
	Save func(key string, data []byte) error
	// Key is the blob's key (file backend: its path).
	Key string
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
		return nil, errors.New("alertcontacts: Load, Save and Key are required")
	}
	return &KVStore{kv: kv}, nil
}

// loadAll reads the blob. Caller holds s.mu.
func (s *KVStore) loadAll() (map[string][]Contact, error) {
	all := map[string][]Contact{}
	b, err := s.kv.Load(s.kv.Key)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return all, nil
	case err != nil:
		return nil, fmt.Errorf("alertcontacts: read: %w", err)
	case len(b) == 0:
		return all, nil
	}
	if err := json.Unmarshal(b, &all); err != nil {
		return nil, fmt.Errorf("alertcontacts: decode: %w", err)
	}
	for t, cs := range all {
		kept := cs[:0]
		for _, c := range cs {
			if c.TenantID == t { // a hand-edited blob cannot plant a foreign row
				kept = append(kept, c)
			}
		}
		all[t] = kept
	}
	return all, nil
}

// load reads one tenant's list. Caller holds s.mu.
func (s *KVStore) load(tenant string) ([]Contact, map[string][]Contact, error) {
	all, err := s.loadAll()
	if err != nil {
		return nil, nil, err
	}
	return append([]Contact(nil), all[tenant]...), all, nil
}

func (s *KVStore) save(all map[string][]Contact, tenant string, cs []Contact) error {
	if len(cs) == 0 {
		delete(all, tenant)
	} else {
		all[tenant] = cs
	}
	b, err := json.Marshal(all)
	if err != nil {
		return err
	}
	return s.kv.Save(s.kv.Key, b)
}

func sortContacts(cs []Contact) {
	sort.Slice(cs, func(i, j int) bool {
		if cs[i].Kind != cs[j].Kind {
			return cs[i].Kind < cs[j].Kind
		}
		if cs[i].Address != cs[j].Address {
			return cs[i].Address < cs[j].Address
		}
		return cs[i].ID < cs[j].ID
	})
}

// List returns the scope's contacts.
func (s *KVStore) List(_ context.Context, tenant string, cross bool) ([]Contact, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	all, err := s.loadAll()
	if err != nil {
		return nil, err
	}
	out := []Contact{}
	if cross {
		for _, cs := range all {
			out = append(out, cs...)
		}
	} else if t, ok := CustomerTenant(tenant); ok {
		out = append(out, all[t]...)
	}
	sortContacts(out)
	return out, nil
}

// Get returns one contact the scope can see.
func (s *KVStore) Get(ctx context.Context, tenant string, cross bool, id string) (Contact, bool, error) {
	if !ValidID(id) {
		return Contact{}, false, nil
	}
	cs, err := s.List(ctx, tenant, cross)
	if err != nil {
		return Contact{}, false, err
	}
	for _, c := range cs {
		if c.ID == id {
			return c, true, nil
		}
	}
	return Contact{}, false, nil
}

// Create inserts under tenant.
func (s *KVStore) Create(_ context.Context, tenant string, c Contact) error {
	t, ok := CustomerTenant(tenant)
	if !ok {
		return ErrTenant
	}
	if !ValidID(c.ID) {
		return fmt.Errorf("alertcontacts: malformed id")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, all, err := s.load(t)
	if err != nil {
		return err
	}
	n := 0
	for _, e := range cs {
		if e.Kind == c.Kind {
			n++
			if strings.EqualFold(e.Address, c.Address) {
				return ErrDuplicate
			}
		}
	}
	if n >= Limit(c.Kind) {
		return ErrLimit
	}
	c.TenantID = t
	cs = append(cs, c)
	sortContacts(cs)
	return s.save(all, t, cs)
}

// Update rewrites an existing contact of tenant.
func (s *KVStore) Update(_ context.Context, tenant string, c Contact) (bool, error) {
	t, ok := CustomerTenant(tenant)
	if !ok {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, all, err := s.load(t)
	if err != nil {
		return false, err
	}
	idx := -1
	for i, e := range cs {
		if e.ID == c.ID {
			idx = i
		} else if e.Kind == c.Kind && strings.EqualFold(e.Address, c.Address) {
			return false, ErrDuplicate
		}
	}
	if idx < 0 {
		return false, nil
	}
	c.TenantID = t
	cs[idx] = c
	sortContacts(cs)
	return true, s.save(all, t, cs)
}

// Delete removes one contact of tenant.
func (s *KVStore) Delete(_ context.Context, tenant, id string) (bool, error) {
	t, ok := CustomerTenant(tenant)
	if !ok || !ValidID(id) {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, all, err := s.load(t)
	if err != nil {
		return false, err
	}
	kept := cs[:0]
	found := false
	for _, e := range cs {
		if e.ID == id {
			found = true
			continue
		}
		kept = append(kept, e)
	}
	if !found {
		return false, nil
	}
	return true, s.save(all, t, kept)
}

// RecordTest stamps the outcome of a test send.
func (s *KVStore) RecordTest(_ context.Context, tenant, id string, at time.Time, ok bool) error {
	t, okT := CustomerTenant(tenant)
	if !okT {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	cs, all, err := s.load(t)
	if err != nil {
		return err
	}
	for i := range cs {
		if cs[i].ID == id {
			at := at.UTC()
			cs[i].LastTestAt, cs[i].LastTest = &at, testWord(ok)
			return s.save(all, t, cs)
		}
	}
	return nil
}

func testWord(ok bool) string {
	if ok {
		return "sent"
	}
	return "failed"
}
