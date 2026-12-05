// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package configdrift

import (
	"sync"
	"time"
)

// ownsessions.go — Correlix's OWN device sessions, so a change hint they cause
// never triggers another pull (self-echo).
//
// Lab 2026-12-03/05: a sync check or backup logs in to a Cisco cEdge and reads
// the running configuration. The device answers with a ciscoConfigManEvent
// trap (destination commandSource = the configuration shown on a terminal) and
// vManage relays the login. The change-ledger bridge turns that trap into a
// device_config_change hint, the hint schedules another pull 45 s later, and
// the loop repeated about once a minute per device: ~210 config traps and ~240
// admin logins an hour, and correlation objects built from Correlix's own
// sessions. The 2026-12-02 config-sync decision exists to avoid exactly this
// AAA load.
//
// The rule is vendor-agnostic: a change reported for a device between the start
// of one of OUR sessions on it (minus a small clock-skew margin) and
// ownEchoAfter past its end is attributed to that session and does not earn an
// early check. A genuine operator change inside that window is still found by
// the device's regular slot; nothing is lost but a few minutes of latency.

const (
	// ownEchoBefore tolerates device/collector clock skew ahead of our session.
	ownEchoBefore = 10 * time.Second
	// ownEchoAfter covers trap/syslog delivery plus the bridge's 60 s pass.
	ownEchoAfter = 150 * time.Second
	// maxOwnSessions bounds the map (one entry per device; pruned when full).
	maxOwnSessions = 16384
)

type ownSession struct{ start, end time.Time }

type ownSessions struct {
	mu sync.Mutex
	m  map[stateKey]ownSession
}

// note records one of our sessions on a device. An end before start is
// treated as an instant session at start.
func (o *ownSessions) note(k stateKey, start, end time.Time) {
	if end.Before(start) {
		end = start
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.m == nil {
		o.m = make(map[stateKey]ownSession)
	}
	if len(o.m) >= maxOwnSessions {
		cutoff := end.Add(-time.Hour)
		for key, s := range o.m {
			if s.end.Before(cutoff) {
				delete(o.m, key)
			}
		}
		if len(o.m) >= maxOwnSessions { // still full: forget the oldest-known rather than grow
			for key := range o.m {
				delete(o.m, key)
				break
			}
		}
	}
	o.m[k] = ownSession{start: start, end: end}
}

// echoes reports whether a change at `at` on the device falls inside our last
// session's echo window.
func (o *ownSessions) echoes(k stateKey, at time.Time) bool {
	if at.IsZero() {
		return false
	}
	o.mu.Lock()
	s, ok := o.m[k]
	o.mu.Unlock()
	if !ok {
		return false
	}
	return !at.Before(s.start.Add(-ownEchoBefore)) && !at.After(s.end.Add(ownEchoAfter))
}
