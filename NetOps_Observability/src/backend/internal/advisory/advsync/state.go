// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package advsync

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"

	"netops/backend/internal/advisory/jsonguard"
	"netops/backend/internal/platformdb"
)

// state.go — the sync's persisted cursors (§9: idempotent, resumable).
//
// One JSON file under <corpus>/_sync/state.json holds, per source: the last
// attempt / success / error, the conditional-GET validators of its index,
// and the per-document "seen" stamps that ARE the cursor (a changes.csv row
// timestamp, an RSS item's revision, a content hash). The corpus is
// platform-global public data, so this file is too: no tenant ever appears in
// it.
//
// A document is re-fetched only when its stamp changes; a crash between a
// document write and the state write costs one re-fetch (Upsert is
// idempotent), never a lost document.

// Bounds (§9).
const (
	maxSeenPerSource   = 60_000
	maxValidators      = 128
	maxStateBytes      = 32 << 20
	stateDirName       = "_sync"
	stateFileName      = "state.json"
	kevFileName        = "kev.json"
	stateSchemaVersion = 1
)

// Validator is one URL's conditional-GET pair.
type Validator struct {
	ETag         string `json:"etag,omitempty"`
	LastModified string `json:"last_modified,omitempty"`
	// Hash is the sha512 of the last body, for sources that publish no
	// validators (an unchanged body is then skipped by content).
	Hash string `json:"hash,omitempty"`
}

// RunStats is what one run of a source did.
type RunStats struct {
	Listed   int `json:"listed"`   // index rows / feed items seen
	Due      int `json:"due"`      // documents whose stamp changed
	Fetched  int `json:"fetched"`  // documents downloaded
	Written  int `json:"written"`  // corpus records written
	Skipped  int `json:"skipped"`  // unchanged, stale or out of scope
	Failed   int `json:"failed"`   // documents that failed (not found, invalid, digest mismatch)
	Deferred int `json:"deferred"` // due but left for a later run (per-run bound / backfill window)
	// DeferredRecent counts the deferred documents inside the recent
	// backfill window (they are fetched before anything older).
	DeferredRecent int `json:"deferred_recent"`
}

// SourceState is one source's persisted progress.
type SourceState struct {
	LastAttempt         time.Time            `json:"last_attempt,omitempty"`
	LastSuccess         time.Time            `json:"last_success,omitempty"`
	LastError           string               `json:"last_error,omitempty"`
	ErrorClass          string               `json:"error_class,omitempty"`
	ConsecutiveFailures int                  `json:"consecutive_failures,omitempty"`
	NextDue             time.Time            `json:"next_due,omitempty"`
	Validators          map[string]Validator `json:"validators,omitempty"`
	Seen                map[string]string    `json:"seen,omitempty"`
	Backlog             int                  `json:"backlog"`
	LastRun             RunStats             `json:"last_run"`
	// Cursor is a source-specific watermark (the CVE delta's fetchTime).
	Cursor string `json:"cursor,omitempty"`
	// Gap is set when the source knows it may have missed changes (the CVE
	// delta was not polled within one publication run).
	Gap string `json:"gap,omitempty"`
}

type stateFile struct {
	Version int                     `json:"version"`
	Sources map[string]*SourceState `json:"sources"`
}

// StateStore persists SourceState under the corpus directory.
type StateStore struct {
	dir string
	mu  sync.Mutex
	st  stateFile
}

// OpenState loads (or starts) the state file under corpusDir/_sync. A file
// that exists but cannot be read is an ERROR: starting empty would re-fetch
// every source and, worse, forget that a source was unreachable.
func OpenState(corpusDir string) (*StateStore, error) {
	dir := filepath.Join(filepath.Clean(corpusDir), stateDirName)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("advsync: create state directory: %w", err)
	}
	s := &StateStore{dir: dir, st: stateFile{Version: stateSchemaVersion, Sources: map[string]*SourceState{}}}
	f, err := os.Open(filepath.Join(dir, stateFileName)) // #nosec G304 -- fixed name under the configured corpus dir
	if errors.Is(err, fs.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("advsync: open state: %w", err)
	}
	data, rerr := jsonguard.ReadBounded(f, maxStateBytes)
	cerr := f.Close()
	if rerr != nil {
		return nil, fmt.Errorf("advsync: read state: %w", rerr)
	}
	if cerr != nil {
		return nil, fmt.Errorf("advsync: close state: %w", cerr)
	}
	var st stateFile
	if err := jsonguard.Decode(data, maxStateBytes, 8, &st); err != nil {
		return nil, fmt.Errorf("advsync: decode state: %w", err)
	}
	if st.Sources == nil {
		st.Sources = map[string]*SourceState{}
	}
	st.Version = stateSchemaVersion
	s.st = st
	return s, nil
}

// Get returns a copy of one source's state (zero value when never run).
func (s *StateStore) Get(id string) SourceState {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cur, ok := s.st.Sources[id]; ok {
		return cloneState(*cur)
	}
	return SourceState{}
}

// Put replaces one source's state and persists the file atomically.
func (s *StateStore) Put(id string, st SourceState) error {
	st = boundState(cloneState(st))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.st.Sources[id] = &st
	data, err := json.MarshalIndent(s.st, "", " ")
	if err != nil {
		return fmt.Errorf("advsync: encode state: %w", err)
	}
	if err := platformdb.WriteFileAtomic(filepath.Join(s.dir, stateFileName), data, 0o600); err != nil {
		return fmt.Errorf("advsync: write state: %w", err)
	}
	return nil
}

// SaveKEV persists the raw KEV catalog (so a restart joins KEV without a
// network round trip); LoadKEV reads it back (nil when absent).
func (s *StateStore) SaveKEV(raw []byte) error {
	if err := platformdb.WriteFileAtomic(filepath.Join(s.dir, kevFileName), raw, 0o600); err != nil {
		return fmt.Errorf("advsync: write kev: %w", err)
	}
	return nil
}

// LoadKEV returns the stored catalog bytes, or nil when none was stored.
func (s *StateStore) LoadKEV() ([]byte, error) {
	f, err := os.Open(filepath.Join(s.dir, kevFileName)) // #nosec G304 -- fixed name under the configured corpus dir
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("advsync: open kev: %w", err)
	}
	data, rerr := jsonguard.ReadBounded(f, 32<<20)
	cerr := f.Close()
	if rerr != nil {
		return nil, fmt.Errorf("advsync: read kev: %w", rerr)
	}
	if cerr != nil {
		return nil, fmt.Errorf("advsync: close kev: %w", cerr)
	}
	return data, nil
}

func cloneState(in SourceState) SourceState {
	out := in
	if in.Validators != nil {
		out.Validators = make(map[string]Validator, len(in.Validators))
		for k, v := range in.Validators {
			out.Validators[k] = v
		}
	}
	if in.Seen != nil {
		out.Seen = make(map[string]string, len(in.Seen))
		for k, v := range in.Seen {
			out.Seen[k] = v
		}
	}
	return out
}

// boundState trims the maps to their bounds, dropping keys in sorted order
// (an over-bound map only means a few documents are re-fetched once).
func boundState(st SourceState) SourceState {
	st.Seen = trimMap(st.Seen, maxSeenPerSource)
	if len(st.Validators) > maxValidators {
		keys := make([]string, 0, len(st.Validators))
		for k := range st.Validators {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys[maxValidators:] {
			delete(st.Validators, k)
		}
	}
	if len(st.LastError) > 500 {
		st.LastError = st.LastError[:500]
	}
	return st
}

func trimMap(m map[string]string, max int) map[string]string {
	if len(m) <= max {
		return m
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys[:len(keys)-max] {
		delete(m, k)
	}
	return m
}
