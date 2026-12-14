// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package devicelogin holds one workspace setting: how its people sign in to
// devices (owner, 2026-12-13). The default is to ask for the person's own device
// login each time. A workspace may ask once per Correlix session instead, or name
// a saved account for packet capture. A shared account never opens a shell:
// Connect then still asks.
//
// A workspace that set nothing asks. There is no platform default to inherit: an
// account with capture rights is each workspace's own decision.
package devicelogin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"
)

// Mode is how people sign in to devices.
type Mode string

// The modes.
const (
	ModeAsk     Mode = "ask"     // each person's own login, each time
	ModeSession Mode = "session" // each person's own login, once per Correlix session (Holder)
	ModeSaved   Mode = "saved"   // a saved account, where the workspace allows it
	// ModeCorrelix: the AD, LDAP or TACACS+ password the person signed in to
	// Correlix with, on their own workspace's devices whose SSH fingerprint an
	// administrator confirmed. Anybody it cannot serve is asked.
	ModeCorrelix Mode = "correlix"
)

// Account names the saved account a packet capture uses in ModeSaved.
type Account string

// The accounts.
const (
	AccountCapture Account = "capture" // a separate account, for captures only
	AccountDevice  Account = "device"  // the workspace's own device login
)

// ErrInvalid: a value outside the closed sets.
var ErrInvalid = errors.New(`mode must be "ask", "session", "correlix" or "saved", and capture_account "capture" or "device"`)

// Settings is one workspace's choice.
type Settings struct {
	Mode           Mode       `json:"mode"`
	CaptureAccount Account    `json:"capture_account"`
	UpdatedAt      *time.Time `json:"updated_at,omitempty"`
	UpdatedBy      string     `json:"updated_by,omitempty"`
}

func (s Settings) valid() bool {
	return (s.Mode == ModeAsk || s.Mode == ModeSession || s.Mode == ModeCorrelix || s.Mode == ModeSaved) &&
		(s.CaptureAccount == AccountCapture || s.CaptureAccount == AccountDevice)
}

func defaults() Settings { return Settings{Mode: ModeAsk, CaptureAccount: AccountCapture} }

// KV is the platform key-value seam: a missing key is fs.ErrNotExist.
type KV interface {
	Load(key string) ([]byte, error)
	Save(key string, data []byte) error
}

type document struct {
	Version    int                 `json:"version"`
	Workspaces map[string]Settings `json:"workspaces"`
}

// Store keeps one Settings per workspace. Every call names exactly one
// workspace and nothing lists them (§3a). It reads the backing key each time, so
// a change made on one api replica is seen on another.
type Store struct {
	mu  sync.Mutex
	kv  KV
	key string
	now func() time.Time
}

// NewStore builds the store over its injected seams.
func NewStore(kv KV, key string, now func() time.Time) (*Store, error) {
	if kv == nil || key == "" || now == nil {
		return nil, errors.New("devicelogin: the store needs a KV, a key and a clock")
	}
	return &Store{kv: kv, key: key, now: now}, nil
}

func workspaceKey(tenant string) string { return strings.ToLower(strings.TrimSpace(tenant)) }

func (s *Store) read() (document, error) {
	doc := document{Workspaces: map[string]Settings{}}
	b, err := s.kv.Load(s.key)
	if errors.Is(err, fs.ErrNotExist) || (err == nil && len(b) == 0) {
		return doc, nil
	}
	if err != nil {
		return doc, fmt.Errorf("devicelogin: the settings could not be read: %w", err)
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return doc, fmt.Errorf("devicelogin: the settings could not be parsed: %w", err)
	}
	if doc.Workspaces == nil {
		doc.Workspaces = map[string]Settings{}
	}
	return doc, nil
}

// Get returns the workspace's choice, or the default. A stored value outside the
// closed sets reads as the default: in doubt, ask.
func (s *Store) Get(tenant string) (Settings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return defaults(), err
	}
	if set, ok := doc.Workspaces[workspaceKey(tenant)]; ok && set.valid() {
		return set, nil
	}
	return defaults(), nil
}

// Set stores the workspace's choice. actor is the authenticated principal.
func (s *Store) Set(tenant string, mode Mode, account Account, actor string) (Settings, error) {
	key := workspaceKey(tenant)
	if key == "" {
		return Settings{}, errors.New("devicelogin: no workspace")
	}
	at := s.now().UTC()
	set := Settings{Mode: mode, CaptureAccount: account, UpdatedAt: &at, UpdatedBy: actor}
	if !set.valid() {
		return Settings{}, ErrInvalid
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return Settings{}, err
	}
	doc.Version = 1
	doc.Workspaces[key] = set
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return Settings{}, err
	}
	if err := s.kv.Save(s.key, b); err != nil {
		return Settings{}, fmt.Errorf("devicelogin: the settings were not saved: %w", err)
	}
	return set, nil
}
