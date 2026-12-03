// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// outbuf.go — the HTTP transport's bounded output log.
//
// Device output is addressed by ABSOLUTE byte offset (uint64, from 0 at shell
// start). The buffer retains the most recent `cap` bytes so a browser whose
// stream dropped can re-attach with ?since=<next offset it expected> and miss
// nothing that is still retained.
//
// Backpressure, never unbounded memory (§9): bytes not yet delivered to any
// stream are never evicted. When the buffer is full of undelivered output the
// device-side writer BLOCKS — which stops reading the SSH channel, so SSH flow
// control pushes back on the device itself — for up to `stall`; past that the
// writer returns ErrSlowClient and the session closes with ReasonSlowClient.
// Bytes already delivered at least once may be evicted to make room; a stream
// re-attaching from before the retained window is told how much it lost.

import (
	"errors"
	"sync"
	"time"
)

var errBadOffset = errors.New("devicessh: offset is ahead of the output")

type outBuffer struct {
	mu    sync.Mutex
	ring  []byte
	base  uint64 // offset of the oldest retained byte
	head  uint64 // offset one past the newest byte
	sent  uint64 // everything below this has been delivered to a stream at least once
	stall time.Duration

	closed bool
	// change is closed and replaced on every state change: a broadcast that
	// select-able waiters (stream pumps, a blocked writer) can wait on.
	change chan struct{}
}

func newOutBuffer(capacity int, stall time.Duration) *outBuffer {
	return &outBuffer{ring: make([]byte, capacity), stall: stall, change: make(chan struct{})}
}

func (b *outBuffer) broadcastLocked() {
	close(b.change)
	b.change = make(chan struct{})
}

// Write appends device output, blocking while the buffer is full of
// undelivered bytes (see the file comment). It is the session's output sink.
func (b *outBuffer) Write(p []byte) (int, error) {
	written := 0
	var stall *time.Timer
	defer func() {
		if stall != nil {
			stall.Stop()
		}
	}()
	for len(p) > 0 {
		b.mu.Lock()
		if b.closed {
			b.mu.Unlock()
			return written, ErrClientGone
		}
		capacity := uint64(len(b.ring))
		undelivered := b.head - b.sent
		room := capacity - undelivered
		if room == 0 {
			wait := b.change
			b.mu.Unlock()
			if stall == nil {
				stall = time.NewTimer(b.stall)
			}
			select {
			case <-wait:
				continue
			case <-stall.C:
				return written, ErrSlowClient
			}
		}
		n := uint64(len(p))
		if n > room {
			n = room
		}
		at := b.head % capacity
		c := uint64(copy(b.ring[at:], p[:n]))
		copy(b.ring, p[c:n])
		b.head += n
		if b.head-b.base > capacity {
			b.base = b.head - capacity // evicts only delivered bytes: base ≤ sent holds
		}
		b.broadcastLocked()
		b.mu.Unlock()
		p = p[n:]
		written += int(n)
		if stall != nil { // progress made: the stall bound restarts
			stall.Stop()
			stall = nil
		}
	}
	return written, nil
}

// read returns up to max bytes starting at since. lost > 0 means since was
// older than the retained window and output was skipped. When nothing is
// available, data is empty and wait is a channel closed on the next change.
func (b *outBuffer) read(since uint64, max int) (seq uint64, data []byte, lost uint64, closed bool, wait <-chan struct{}, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if since > b.head {
		return 0, nil, 0, false, nil, errBadOffset
	}
	if since < b.base {
		lost = b.base - since
		since = b.base
	}
	if since < b.head {
		n := b.head - since
		if n > uint64(max) {
			n = uint64(max)
		}
		capacity := uint64(len(b.ring))
		data = make([]byte, n)
		at := since % capacity
		c := uint64(copy(data, b.ring[at:]))
		copy(data[c:], b.ring)
		return since, data, lost, false, nil, nil
	}
	return since, nil, lost, b.closed, b.change, nil
}

// markSent records that everything below upto reached a stream, which makes
// it evictable and frees room for a blocked writer.
func (b *outBuffer) markSent(upto uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if upto > b.head {
		upto = b.head
	}
	if upto > b.sent {
		b.sent = upto
		b.broadcastLocked()
	}
}

// close marks the end of output: readers drain what is left and then see
// closed; a blocked writer is released.
func (b *outBuffer) close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.closed {
		b.closed = true
		b.broadcastLocked()
	}
}

// offsets reports the retained window (tests, diagnostics).
func (b *outBuffer) offsets() (base, head, sent uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.base, b.head, b.sent
}
