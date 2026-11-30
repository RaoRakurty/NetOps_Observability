// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package outputshape

// store.go — where a tenant's output views live.
//
// ISOLATION LIVES IN THE STORE (§3a rule 4). The file backend holds rows in a
// tenant-keyed map, so a lookup for tenant A only ever walks A's bucket, and the
// Postgres backend (storepg.go, migration 0081) runs every statement under
// WithTenant with the tenant_iso FORCE-RLS policy armed. Neither has a "list
// every tenant" method: nothing in this feature needs one, so nothing may.
//
// OWNERSHIP IS STAMPED, NEVER ACCEPTED (§3a rule 2). Create takes the tenant and
// the author from the resolved principal; the wire type has no tenant field. ""
// and "*" are refused here, so no future caller can reintroduce a wildcard.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/platformdb"
)

// Store is the view seam. Every method takes the caller's CONCRETE tenant;
// Get/Update/Delete answer ErrNotFound for another tenant's id.
type Store interface {
	List(ctx context.Context, tenant string) ([]View, error)
	Get(ctx context.Context, tenant, id string) (View, error)
	Create(ctx context.Context, v View) (View, error)
	Update(ctx context.Context, tenant, id string, v View) (View, error)
	Delete(ctx context.Context, tenant, id string) error
}

// EnvFile is the file backend's path knob.
const EnvFile = "TAC_OUTPUT_VIEWS_FILE"

// newID mints a random id. A crypto/rand failure is not papered over with a
// guessable id: the caller sees the write fail.
func newID() string {
	var b [12]byte
	if _, err := rand.Read(b[:]); err != nil {
		return ""
	}
	return "ov-" + hex.EncodeToString(b[:])
}

// SortViews orders views for display: platform, command, name, id.
func SortViews(vs []View) {
	sort.Slice(vs, func(i, j int) bool {
		a, b := vs[i], vs[j]
		if a.Dialect != b.Dialect {
			return a.Dialect < b.Dialect
		}
		if ca, cb := NormCommand(a.Command), NormCommand(b.Command); ca != cb {
			return ca < cb
		}
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		return a.ID < b.ID
	})
}

// stamp sets the identity fields of a new row.
func stamp(in View, tenant string, at time.Time) (View, error) {
	in.TenantID = tenant
	in.ID = newID()
	if in.ID == "" {
		return View{}, errors.New("outputshape: could not mint a view id")
	}
	in.CreatedAt, in.UpdatedAt, in.Version = at, at, 1
	in.CreatedBy = clip(in.CreatedBy, 128)
	return in, nil
}

// merge folds an update onto the stored row. IDENTITY IS IMMUTABLE: id, owner,
// author and creation time are the previous row's; the version increments.
func merge(prev, next View, at time.Time) View {
	out := next
	out.ID = prev.ID
	out.TenantID = prev.TenantID
	out.CreatedAt = prev.CreatedAt
	out.CreatedBy = prev.CreatedBy
	out.UpdatedAt = at
	out.Version = prev.Version + 1
	return out
}

// FileStore is the non-Postgres backend. Path "" keeps it in memory.
type FileStore struct {
	mu   sync.RWMutex
	path string
	// rows is tenant → id → view. The tenant key IS the isolation boundary.
	rows map[string]map[string]View
	// loadErr reports anything the load dropped or could not read.
	loadErr error
	// unreadable is set when the file EXISTS but its contents are unknown;
	// every write is then refused so the file is never replaced by an empty set.
	unreadable error
	now        func() time.Time
}

var _ Store = (*FileStore)(nil)

// NewFileStore loads the persisted views. A missing file starts empty; a file
// that exists but cannot be read or parsed starts empty, records the error for
// the integrator to log, and refuses every write.
func NewFileStore(path string) *FileStore {
	s := &FileStore{
		path: path,
		rows: map[string]map[string]View{},
		now:  func() time.Time { return time.Now().UTC() },
	}
	if path == "" {
		return s
	}
	b, err := platformdb.Load(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return s
	case err != nil:
		s.loadErr = fmt.Errorf("outputshape: the output-view file could not be read: %w", err)
		s.unreadable = s.loadErr
		return s
	case len(b) == 0:
		return s
	}
	var rows map[string][]View
	if uerr := json.Unmarshal(b, &rows); uerr != nil {
		s.loadErr = fmt.Errorf("outputshape: the output-view file could not be parsed: %w", uerr)
		s.unreadable = s.loadErr
		return s
	}
	for rawTenant, list := range rows {
		t, terr := concreteTenant(rawTenant)
		if terr != nil {
			s.loadErr = errors.New("outputshape: the output-view file holds a non-concrete tenant bucket; it was dropped")
			continue
		}
		for _, v := range list {
			v.TenantID = t // the bucket is authoritative, never the row
			if !ValidID(v.ID) {
				s.loadErr = errors.New("outputshape: the output-view file holds a row with an invalid id; it was dropped")
				continue
			}
			if s.rows[t] == nil {
				s.rows[t] = map[string]View{}
			}
			if len(s.rows[t]) >= MaxViewsPerTenant {
				break
			}
			s.rows[t][v.ID] = v
		}
	}
	return s
}

// LoadErr reports a corrupt-file condition for the integrator to log.
func (s *FileStore) LoadErr() error { return s.loadErr }

// flushLocked persists the whole set. Callers hold the write lock and roll back
// on failure, so the in-memory view never runs ahead of the file.
func (s *FileStore) flushLocked() error {
	if s.unreadable != nil {
		return fmt.Errorf("%w: %w", ErrStoreUnreadable, s.unreadable)
	}
	if s.path == "" {
		return nil
	}
	out := make(map[string][]View, len(s.rows))
	for tenant, bucket := range s.rows {
		list := make([]View, 0, len(bucket))
		for _, v := range bucket {
			list = append(list, v)
		}
		SortViews(list)
		out[tenant] = list
	}
	b, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return platformdb.Save(s.path, b)
}

// List returns one tenant's views. No scope is no rows, never an error.
func (s *FileStore) List(_ context.Context, tenant string) ([]View, error) {
	out := []View{}
	t, err := concreteTenant(tenant)
	if err != nil {
		return out, nil
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, v := range s.rows[t] {
		out = append(out, v)
	}
	SortViews(out)
	return out, nil
}

// Get returns one view of this tenant.
func (s *FileStore) Get(_ context.Context, tenant, id string) (View, error) {
	t, err := concreteTenant(tenant)
	if err != nil {
		return View{}, ErrNotFound
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.rows[t][id]
	if !ok {
		return View{}, ErrNotFound
	}
	return v, nil
}

// duplicateLocked reports another row of the tenant with the same key.
func (s *FileStore) duplicateLocked(tenant, exceptID string, v View) bool {
	for id, row := range s.rows[tenant] {
		if id != exceptID && row.key() == v.key() {
			return true
		}
	}
	return false
}

// Create stores a new view, stamping its identity.
func (s *FileStore) Create(_ context.Context, in View) (View, error) {
	t, err := concreteTenant(in.TenantID)
	if err != nil {
		return View{}, err
	}
	in, err = stamp(in, t, s.now())
	if err != nil {
		return View{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.rows[t] == nil {
		s.rows[t] = map[string]View{}
	}
	if len(s.rows[t]) >= MaxViewsPerTenant {
		return View{}, ErrFull
	}
	if s.duplicateLocked(t, "", in) {
		return View{}, ErrDuplicate
	}
	s.rows[t][in.ID] = in
	if ferr := s.flushLocked(); ferr != nil {
		delete(s.rows[t], in.ID)
		return View{}, ferr
	}
	return in, nil
}

// Update replaces a view's content; identity is kept.
func (s *FileStore) Update(_ context.Context, tenant, id string, next View) (View, error) {
	t, err := concreteTenant(tenant)
	if err != nil {
		return View{}, ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.rows[t][id]
	if !ok {
		return View{}, ErrNotFound
	}
	merged := merge(prev, next, s.now())
	if s.duplicateLocked(t, id, merged) {
		return View{}, ErrDuplicate
	}
	s.rows[t][id] = merged
	if ferr := s.flushLocked(); ferr != nil {
		s.rows[t][id] = prev
		return View{}, ferr
	}
	return merged, nil
}

// Delete removes a view.
func (s *FileStore) Delete(_ context.Context, tenant, id string) error {
	t, err := concreteTenant(tenant)
	if err != nil {
		return ErrNotFound
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prev, ok := s.rows[t][id]
	if !ok {
		return ErrNotFound
	}
	delete(s.rows[t], id)
	if ferr := s.flushLocked(); ferr != nil {
		s.rows[t][id] = prev
		return ferr
	}
	return nil
}
