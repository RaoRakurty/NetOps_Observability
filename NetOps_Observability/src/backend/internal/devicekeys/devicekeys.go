// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

// Package devicekeys records which device SSH keys an administrator has confirmed
// (owner, 2026-12-14). Correlix saves the first key a device shows and refuses a
// different one later; that proves the device did not change, not that the first
// one was the right device. A confirmation is a person's statement that it was,
// and it is what a person's own Correlix password will need before it is sent
// there.
//
// A confirmation names one exact fingerprint at one address in one workspace. It
// never follows a device to a new key.
package devicekeys

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"strings"
	"sync"
	"time"
)

// Confirmation is one administrator's statement about one key.
type Confirmation struct {
	Fingerprint string    `json:"fingerprint"`
	By          string    `json:"by"`
	At          time.Time `json:"at"`
}

// KV is the platform key-value seam: a missing key is fs.ErrNotExist.
type KV interface {
	Load(key string) ([]byte, error)
	Save(key string, data []byte) error
}

type document struct {
	Version int `json:"version"`
	// Workspaces maps a workspace, then a device address, to its confirmation.
	Workspaces map[string]map[string]Confirmation `json:"workspaces"`
}

// Store keeps the confirmations. Every call names exactly one workspace and
// nothing lists them (§3a): addresses repeat between workspaces. It reads the
// backing key each time, so one api replica sees what another wrote.
type Store struct {
	mu  sync.Mutex
	kv  KV
	key string
	now func() time.Time
}

// NewStore builds the store over its injected seams.
func NewStore(kv KV, key string, now func() time.Time) (*Store, error) {
	if kv == nil || key == "" || now == nil {
		return nil, errors.New("devicekeys: the store needs a KV, a key and a clock")
	}
	return &Store{kv: kv, key: key, now: now}, nil
}

var errNoWorkspace = errors.New("devicekeys: no workspace")

func workspaceKey(tenant string) string { return strings.ToLower(strings.TrimSpace(tenant)) }

func (s *Store) read() (document, error) {
	doc := document{}
	b, err := s.kv.Load(s.key)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return doc, fmt.Errorf("devicekeys: the confirmations could not be read: %w", err)
	case len(b) > 0:
		if err := json.Unmarshal(b, &doc); err != nil {
			return doc, fmt.Errorf("devicekeys: the confirmations could not be parsed: %w", err)
		}
	}
	if doc.Workspaces == nil {
		doc.Workspaces = map[string]map[string]Confirmation{}
	}
	return doc, nil
}

func (s *Store) write(doc document) error {
	doc.Version = 1
	b, err := json.Marshal(doc)
	if err != nil {
		return err
	}
	if err := s.kv.Save(s.key, b); err != nil {
		return fmt.Errorf("devicekeys: the confirmations were not saved: %w", err)
	}
	return nil
}

// All returns one workspace's confirmations by device address. An error means
// nothing is known to be confirmed.
func (s *Store) All(tenant string) (map[string]Confirmation, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return nil, err
	}
	return doc.Workspaces[workspaceKey(tenant)], nil
}

// Confirm records that actor, the authenticated principal, vouches for these
// fingerprints by address.
func (s *Store) Confirm(tenant, actor string, keys map[string]string) error {
	ws := workspaceKey(tenant)
	if ws == "" {
		return errNoWorkspace
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return err
	}
	if doc.Workspaces[ws] == nil {
		doc.Workspaces[ws] = map[string]Confirmation{}
	}
	at := s.now().UTC()
	for addr, fp := range keys {
		if addr == "" || fp == "" {
			return errors.New("devicekeys: a confirmation needs an address and a fingerprint")
		}
		doc.Workspaces[ws][addr] = Confirmation{Fingerprint: fp, By: actor, At: at}
	}
	return s.write(doc)
}

// Drop removes the confirmation for one address, if there is one.
func (s *Store) Drop(tenant, addr string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	doc, err := s.read()
	if err != nil {
		return err
	}
	ws := workspaceKey(tenant)
	if _, ok := doc.Workspaces[ws][addr]; !ok {
		return nil
	}
	delete(doc.Workspaces[ws], addr)
	return s.write(doc)
}
