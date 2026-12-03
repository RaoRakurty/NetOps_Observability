// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package egress

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"sync"
	"sync/atomic"
	"time"
)

// store.go — the one platform-global record, cached as the LAST GOOD copy.
//
// The record lives in the platform kv (app_kv on Postgres, a 0600 file on
// the file backend); the proxy password is sealed with the platform DEK. It is
// re-read on every save and periodically (RefreshLoop), so a change saved on
// another api replica reaches this one within one interval. A read that fails
// keeps the last good record in force and is LOUD (log on the transition,
// counter, a banner on the page) — an unreadable store must never silently
// drop the inspection CA and break every outbound feature at once.

// FieldProxyPassword is the vault AAD field id of the sealed proxy password.
// Stable: changing it makes the stored ciphertext undecryptable.
const FieldProxyPassword = "egress.proxy.password" // #nosec G101 -- vault AAD field id (a config key name), not a credential

// DefaultKey is the platform-kv key of the record.
const DefaultKey = "/data/outbound_network.json"

// Xform is the vault seal/open transform for a platform-scoped secret field.
type Xform func(fieldID, value string) (string, error)

// StoreDeps are the store's collaborators. Load/Save are required.
type StoreDeps struct {
	Key  string
	Load func(key string) ([]byte, error)
	Save func(key string, data []byte) error
	Seal Xform
	Open Xform
	Log  LogFunc
	// OnChange receives every newly adopted record (the Manager's Apply).
	OnChange func(Config)
}

// ErrStoreUnreadable refuses a save over a record this process has never
// been able to read (it may hold a sealed proxy password and trusted CAs that
// a save from an empty copy would destroy), unless the administrator asks.
var ErrStoreUnreadable = errors.New("The saved outbound network settings could not be read, so they cannot be changed safely. Correlix keeps retrying every minute. To replace them with what you enter now, tick 'Replace the saved settings' and save again.")

// Store holds the record.
type Store struct {
	d StoreDeps

	saveMu   sync.Mutex
	mu       sync.RWMutex
	cfg      Config
	everRead bool
	readErr  error

	readFailures atomic.Uint64
	saveFailures atomic.Uint64
}

// NewStore builds the store and performs the first read (a failure is not
// fatal: the installation settings stay in force, loudly).
func NewStore(d StoreDeps) *Store {
	if d.Key == "" {
		d.Key = DefaultKey
	}
	if d.Seal == nil {
		d.Seal = passthrough
	}
	if d.Open == nil {
		d.Open = passthrough
	}
	s := &Store{d: d, cfg: DefaultConfig()}
	if err := s.Refresh(); err != nil {
		s.log("error", "the outbound network settings could not be read at start-up; the installation settings are in force until they can be", map[string]any{"error": err.Error()})
	}
	return s
}

func passthrough(_, v string) (string, error) { return v, nil }

func (s *Store) log(level, msg string, f map[string]any) {
	if s.d.Log != nil {
		s.d.Log(level, msg, f)
	}
}

// Refresh re-reads the record. On failure the last good copy stays.
func (s *Store) Refresh() error {
	if s.d.Load == nil {
		return s.recordReadErr(errors.New("outbound network store has no backend"))
	}
	b, err := s.d.Load(s.d.Key)
	switch {
	case errors.Is(err, fs.ErrNotExist), err == nil && len(b) == 0:
		s.adopt(DefaultConfig())
		return nil
	case err != nil:
		return s.recordReadErr(fmt.Errorf("read: %w", err))
	}
	var stored Config
	if uerr := json.Unmarshal(b, &stored); uerr != nil {
		return s.recordReadErr(fmt.Errorf("decode: %w", uerr))
	}
	pw, oerr := s.d.Open(FieldProxyPassword, stored.ProxyPassword)
	if oerr != nil {
		return s.recordReadErr(fmt.Errorf("unseal: %w", oerr))
	}
	stored.ProxyPassword = pw
	stored = stored.normalize()
	if verr := stored.Validate(); verr != nil {
		// A record that no longer validates (hand-edited, or a rule tightened)
		// is refused as a whole rather than half-applied.
		return s.recordReadErr(fmt.Errorf("stored record invalid: %w", verr))
	}
	s.adopt(stored)
	return nil
}

func (s *Store) adopt(c Config) {
	s.mu.Lock()
	recovered := s.readErr != nil
	changed := !s.everRead || !sameConfig(s.cfg, c)
	s.cfg = c
	s.everRead = true
	s.readErr = nil
	s.mu.Unlock()
	if recovered {
		s.log("info", "the outbound network settings are readable again", nil)
	}
	if changed && s.d.OnChange != nil {
		s.d.OnChange(c)
	}
}

func (s *Store) recordReadErr(err error) error {
	s.readFailures.Add(1)
	s.mu.Lock()
	first := s.readErr == nil
	s.readErr = err
	s.mu.Unlock()
	if first {
		s.log("error", "the outbound network settings could NOT be read; the last good settings stay in force until a read succeeds", map[string]any{"error": err.Error()})
	}
	return err
}

func sameConfig(a, b Config) bool {
	ja, errA := json.Marshal(a)
	jb, errB := json.Marshal(b)
	return errA == nil && errB == nil && string(ja) == string(jb)
}

// Current is the record in force (a copy; the password included — render
// through the API's view).
func (s *Store) Current() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.cfg
	c.NoProxy = append([]string(nil), s.cfg.NoProxy...)
	c.CAs = append([]TrustedCA(nil), s.cfg.CAs...)
	return c
}

// Health: ok = the last read succeeded; everRead = something was read.
func (s *Store) Health() (ok, everRead bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.readErr == nil, s.everRead
}

// Counters for the metrics surface.
func (s *Store) Counters() (readFailures, saveFailures uint64) {
	return s.readFailures.Load(), s.saveFailures.Load()
}

// Update is read-merge-write under one lock.
func (s *Store) Update(replaceUnreadable bool, mutate func(cur Config) (Config, error)) (Config, error) {
	s.saveMu.Lock()
	defer s.saveMu.Unlock()
	next, err := mutate(s.Current())
	if err != nil {
		return Config{}, err
	}
	if err := s.save(next, replaceUnreadable); err != nil {
		return Config{}, err
	}
	return s.Current(), nil
}

func (s *Store) save(next Config, replaceUnreadable bool) error {
	next = next.normalize()
	if err := next.Validate(); err != nil {
		return err
	}
	if ok, everRead := s.Health(); !ok && !everRead && !replaceUnreadable {
		return ErrStoreUnreadable
	}
	sealed := next
	pw, err := s.d.Seal(FieldProxyPassword, next.ProxyPassword)
	if err != nil {
		s.saveFailures.Add(1)
		return fmt.Errorf("seal: %w", err)
	}
	sealed.ProxyPassword = pw
	b, err := json.Marshal(sealed)
	if err != nil {
		s.saveFailures.Add(1)
		return fmt.Errorf("encode: %w", err)
	}
	if s.d.Save == nil {
		s.saveFailures.Add(1)
		return errors.New("outbound network store has no backend")
	}
	if err := s.d.Save(s.d.Key, b); err != nil {
		s.saveFailures.Add(1)
		return fmt.Errorf("write: %w", err)
	}
	// Adopted only once written: a change that would vanish at the next
	// restart must not appear to work now.
	s.adopt(next)
	return nil
}

// RefreshLoop re-reads the record every interval until ctx ends — how a
// change saved on another replica arrives, and how a failed read recovers.
func (s *Store) RefreshLoop(ctx context.Context, every time.Duration) {
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			// Refresh logs on the transition and counts every failure.
			if err := s.Refresh(); err != nil {
				continue
			}
		}
	}
}
