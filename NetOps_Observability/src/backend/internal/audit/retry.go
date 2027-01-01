// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package audit

import (
	"context"
	"errors"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
)

// retry.go — an audit entry whose first write failed is written again.
//
// Record used to give an entry one attempt of five seconds and then only log that
// it failed (lab, 2026-12-29: 31 entries in three hours). Two things were wrong:
//
//   - A slow database is not a refusal. The entry was given up although the next
//     second would have taken it.
//   - "Failed" was not known. A timeout while COMMIT waits for the disk says
//     nothing about the outcome: one of those 31 entries is in the table.
//
// Both have one answer. The entry keeps the id it got at the start, and the write
// is INSERT … ON CONFLICT (id) DO NOTHING. A second attempt then either writes the
// entry or finds it there; it can never store it twice.
//
// The queue is bounded and in memory. An entry leaves it unwritten in three cases
// only: the queue is full, the database refuses this entry itself (not a timeout),
// or the process ends before the queue is empty. Each is counted and logged with
// the entry's id, time, method and path, so a loss is never silent.

const (
	retryQueueCap  = 10_000
	retryFirstWait = time.Second
	retryMaxWait   = 30 * time.Second
	writeTimeout   = 5 * time.Second
)

// WriteStats is what became of the entries whose first write failed.
type WriteStats struct {
	Pending      int    // waiting for another attempt now
	Written      uint64 // written by a later attempt
	AlreadyThere uint64 // the first attempt had stored it after all
	Lost         uint64 // given up; each one is in the log
}

type pendingEvent struct {
	e    Event
	data []byte
}

// permanent reports a refusal of this very entry, which no later attempt can change:
// malformed data (class 22) or a broken constraint (class 23). Everything else, a
// timeout, a lost connection or a full disk, can pass.
func permanent(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && len(pe.Code) == 5 && (pe.Code[:2] == "22" || pe.Code[:2] == "23")
}

// later queues an entry for another attempt and starts the writer if none runs.
func (s *PGStore) later(p pendingEvent, cause error) {
	s.mu.Lock()
	if full := len(s.pending) >= s.queueCap; full || s.closed {
		s.mu.Unlock()
		why := "the retry queue is full"
		if !full {
			why = "the process is ending"
		}
		s.lose(p.e, why, cause)
		return
	}
	s.pending = append(s.pending, p)
	n, start := len(s.pending), !s.writing
	s.writing = true
	s.mu.Unlock()
	s.errf("audit", "audit entry not confirmed, will be written again", map[string]any{
		"id": p.e.ID, "pending": n, "error": cause.Error()})
	if start {
		go s.writeAgain()
	}
}

// writeAgain writes the queued entries in order, oldest first, and ends when none is
// left. One writer, one connection: a slow database is not helped by many.
func (s *PGStore) writeAgain() {
	wait := retryFirstWait
	for {
		s.mu.Lock()
		if len(s.pending) == 0 {
			s.writing = false
			s.pending = nil // give the backing array back
			s.mu.Unlock()
			return
		}
		p := s.pending[0]
		s.mu.Unlock()

		inserted, err := s.insert(p)
		if err != nil && !permanent(err) {
			s.pause(jitter(wait))
			wait = min(2*wait, retryMaxWait)
			continue
		}
		s.mu.Lock()
		if len(s.pending) == 0 { // Drain gave up on it meanwhile and has counted it
			s.mu.Unlock()
			continue
		}
		s.pending = s.pending[1:]
		s.mu.Unlock()
		switch {
		case err != nil:
			s.lose(p.e, "the database refuses this entry", err)
		case inserted:
			s.written.Add(1)
		default:
			s.alreadyThere.Add(1)
		}
		wait = retryFirstWait
	}
}

// jitter spreads d over [d/2, d), so that several instances do not come back at once.
func jitter(d time.Duration) time.Duration {
	return d/2 + rand.N(d/2) // #nosec G404 -- spreading retries, not a secret
}

func (s *PGStore) lose(e Event, why string, cause error) {
	s.lost.Add(1)
	s.errf("audit", "AUDIT ENTRY LOST", map[string]any{
		"reason": why, "error": cause.Error(), "id": e.ID, "time": e.Time.Format(time.RFC3339Nano),
		"method": e.Method, "path": e.Path, "status": e.Status, "tenant": e.Tenant})
}

// WriteStats is read by /metrics.
func (s *PGStore) WriteStats() WriteStats {
	s.mu.Lock()
	n := len(s.pending)
	s.mu.Unlock()
	return WriteStats{Pending: n, Written: s.written.Load(), AlreadyThere: s.alreadyThere.Load(), Lost: s.lost.Load()}
}

// Drain waits until the queue is empty or ctx ends, for shutdown. What is still queued
// then is counted and logged as lost, entry by entry, and their number returned.
func (s *PGStore) Drain(ctx context.Context) int {
	t := time.NewTicker(50 * time.Millisecond)
	defer t.Stop()
	for {
		s.mu.Lock()
		s.closed = len(s.pending) == 0
		done := s.closed
		s.mu.Unlock()
		if done {
			return 0
		}
		select {
		case <-ctx.Done():
			s.mu.Lock()
			left := s.pending
			s.pending, s.closed = nil, true
			s.mu.Unlock()
			for _, p := range left {
				s.lose(p.e, "the process ended before it was written", ctx.Err())
			}
			return len(left)
		case <-t.C:
		}
	}
}
