// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package prioritystore

import (
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"sync"
	"testing"
	"time"

	"netops/backend/internal/casepriority"
)

type memKV struct {
	mu   sync.Mutex
	blob []byte
	fail error
}

func (m *memKV) kv() KV {
	return KV{Key: "case_priorities.json",
		Load: func(string) ([]byte, error) {
			m.mu.Lock()
			defer m.mu.Unlock()
			if m.fail != nil {
				return nil, m.fail
			}
			if m.blob == nil {
				return nil, fs.ErrNotExist
			}
			return append([]byte(nil), m.blob...), nil
		},
		Save: func(_ string, b []byte) error {
			m.mu.Lock()
			defer m.mu.Unlock()
			m.blob = append([]byte(nil), b...)
			return nil
		}}
}

func newKV(t *testing.T) (*KVStore, *memKV) {
	t.Helper()
	m := &memKV{}
	s, err := NewKVStore(m.kv())
	if err != nil {
		t.Fatal(err)
	}
	return s, m
}

func TestKVStoreConformance(t *testing.T) {
	runConformance(t, func(t *testing.T) Store { s, _ := newKV(t); return s })
}

// An unreadable blob is an error, never "no priorities", and nothing is
// written over it.
func TestKVStoreUnreadableBlob(t *testing.T) {
	ctx := context.Background()
	c := Subject{Kind: KindCase, ID: "c1"}
	s, m := newKV(t)
	m.blob = []byte("{not json")
	if _, _, err := s.Get(ctx, "acme", false, c); err == nil {
		t.Fatal("a corrupt blob read as empty")
	}
	if _, _, err := s.Record(ctx, "acme", c, auto(casepriority.P1, "x", t0)); err == nil {
		t.Fatal("a write went over a corrupt blob")
	}
	if string(m.blob) != "{not json" {
		t.Fatalf("the corrupt blob was overwritten: %q", m.blob)
	}
	m.fail = errors.New("disk")
	if _, err := s.History(ctx, "acme", false, c); err == nil {
		t.Fatal("a failed read returned history")
	}
}

// A hand-edited blob cannot plant a row or change under another tenant's key.
func TestKVStorePlantedRowsAreDropped(t *testing.T) {
	ctx := context.Background()
	c := Subject{Kind: KindCase, ID: "c1"}
	s, m := newKV(t)
	planted := map[string]*kvTenant{"acme": {
		Rows:    map[string]Row{c.key(): {TenantID: "globex", Subject: c, Auto: auto(casepriority.P1, "planted", t0)}},
		Changes: map[string][]Change{c.key(): {{TenantID: "globex", Subject: c, Source: SourceAuto, At: t0}}},
	}}
	b, err := json.Marshal(planted)
	if err != nil {
		t.Fatal(err)
	}
	m.blob = b
	if _, ok, err := s.Get(ctx, "acme", false, c); err != nil || ok {
		t.Fatalf("a row stamped for globex was served to acme: %v %v", ok, err)
	}
	if h, err := s.History(ctx, "acme", false, c); err != nil || len(h) != 0 {
		t.Fatalf("a planted change was served: %+v %v", h, err)
	}
}

// History is bounded per subject.
func TestKVStoreHistoryIsBounded(t *testing.T) {
	ctx := context.Background()
	c := Subject{Kind: KindCase, ID: "c1"}
	s, _ := newKV(t)
	for i := 0; i < kvMaxChangesSubj+20; i++ {
		lvl := casepriority.P1
		if i%2 == 1 {
			lvl = casepriority.P2
		}
		if _, _, err := s.Record(ctx, "acme", c, auto(lvl, "flap", t0.Add(timeStep(i)))); err != nil {
			t.Fatal(err)
		}
	}
	h, err := s.History(ctx, "acme", false, c)
	if err != nil || len(h) != MaxHistory {
		t.Fatalf("history length %d, want %d (%v)", len(h), MaxHistory, err)
	}
	if !h[0].At.After(h[1].At) {
		t.Fatal("history is not newest first")
	}
}

func TestNewKVStoreNeedsTheSeam(t *testing.T) {
	if _, err := NewKVStore(KV{}); err == nil {
		t.Fatal("an empty seam was accepted")
	}
}

func timeStep(i int) time.Duration { return time.Duration(i) * time.Minute }
