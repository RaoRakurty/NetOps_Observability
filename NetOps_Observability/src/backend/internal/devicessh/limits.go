// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Correlix

package devicessh

// limits.go — concurrent-session caps shared by every transport, and the
// metric families the gateway emits.

import (
	"errors"
	"fmt"
	"io"
	"sync"
	"sync/atomic"
)

// ErrUserLimit / ErrGlobalLimit refuse a session start beyond the caps. The
// text is what the operator sees.
var (
	ErrUserLimit   = errors.New("you already have the maximum number of open device terminals — close one and retry")
	ErrGlobalLimit = errors.New("too many device terminals are open on this Correlix — retry shortly")
)

// Limiter caps concurrent sessions per principal and in total. One Limiter is
// shared by the WebSocket and HTTP transports, so falling back to the other
// transport can never double an operator's allowance. The caps are read on
// every Acquire, so a live change applies to the next session.
type Limiter struct {
	MaxPerUser func() int
	MaxTotal   func() int

	mu      sync.Mutex
	perUser map[string]int
	total   int
}

// NewLimiter builds a limiter with the given (live) caps.
func NewLimiter(maxPerUser, maxTotal func() int) *Limiter {
	return &Limiter{MaxPerUser: maxPerUser, MaxTotal: maxTotal, perUser: map[string]int{}}
}

// Acquire reserves one session slot for key (tenant + user). The returned
// release must be called exactly once when the session ends; calling it again
// is a no-op.
func (l *Limiter) Acquire(key string) (release func(), err error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.perUser == nil {
		l.perUser = map[string]int{}
	}
	if max := l.MaxTotal(); l.total >= max {
		return nil, ErrGlobalLimit
	}
	if max := l.MaxPerUser(); l.perUser[key] >= max {
		return nil, ErrUserLimit
	}
	l.total++
	l.perUser[key]++
	var once sync.Once
	return func() {
		once.Do(func() {
			l.mu.Lock()
			defer l.mu.Unlock()
			l.total--
			if l.perUser[key]--; l.perUser[key] <= 0 {
				delete(l.perUser, key)
			}
		})
	}, nil
}

// InUse reports the open sessions in total (tests, diagnostics).
func (l *Limiter) InUse() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.total
}

// Fallback reasons the browser reports when it opens an HTTP session because
// the WebSocket did not work — a closed set (metric label).
const (
	FallbackWSError    = "ws_error"   // the socket failed or closed before it opened
	FallbackWSTimeout  = "ws_timeout" // the socket did not open in time
	FallbackRemembered = "remembered" // this browser session already learned WebSockets are blocked
	FallbackNone       = ""           // not a fallback (a client that chose HTTP directly)
)

var fallbackReasons = []string{FallbackWSError, FallbackWSTimeout, FallbackRemembered}

// NormalizeFallback maps a client-supplied value onto the closed set ("" for
// anything unknown) so a client can never mint a metric series.
func NormalizeFallback(v string) string {
	for _, r := range fallbackReasons {
		if v == r {
			return r
		}
	}
	return FallbackNone
}

var transports = []string{TransportWebSocket, TransportHTTPStream}

// Metrics are the gateway's Prometheus families. Not tenant-labelled on
// purpose: /metrics is not tenant-scoped, so a tenant label would leak tenant
// existence (§3a applied to telemetry).
type Metrics struct {
	sessions   [2]atomic.Int64 // by transport, gauge
	fallbacks  [3]atomic.Int64 // by fallback reason
	reconnects atomic.Int64
	closed     [10]atomic.Int64 // by Reasons index
	refused    [2]atomic.Int64  // user, global
}

func transportIdx(t string) int {
	if t == TransportHTTPStream {
		return 1
	}
	return 0
}

func (m *Metrics) opened(transport string) { m.sessions[transportIdx(transport)].Add(1) }

func (m *Metrics) ended(transport, reason string) {
	m.sessions[transportIdx(transport)].Add(-1)
	for i, r := range Reasons {
		if r == reason {
			m.closed[i].Add(1)
			return
		}
	}
}

func (m *Metrics) fallback(reason string) {
	for i, r := range fallbackReasons {
		if r == reason {
			m.fallbacks[i].Add(1)
			return
		}
	}
}

func (m *Metrics) refusal(err error) {
	switch {
	case errors.Is(err, ErrUserLimit):
		m.refused[0].Add(1)
	case errors.Is(err, ErrGlobalLimit):
		m.refused[1].Add(1)
	}
}

// Sessions returns the open-session gauge for a transport (tests).
func (m *Metrics) Sessions(transport string) int64 { return m.sessions[transportIdx(transport)].Load() }

// Closed returns the closed counter for a reason (tests).
func (m *Metrics) Closed(reason string) int64 {
	for i, r := range Reasons {
		if r == reason {
			return m.closed[i].Load()
		}
	}
	return 0
}

// Reconnects returns the stream-reconnect counter (tests).
func (m *Metrics) Reconnects() int64 { return m.reconnects.Load() }

// Fallbacks returns the fallback counter for a reason (tests).
func (m *Metrics) Fallbacks(reason string) int64 {
	for i, r := range fallbackReasons {
		if r == reason {
			return m.fallbacks[i].Load()
		}
	}
	return 0
}

// Write emits every family in Prometheus text format, zeros included (an
// absent series and a zero series mean different things to an alert).
func (m *Metrics) Write(w io.Writer) {
	if m == nil {
		return
	}
	p := func(format string, a ...any) { _, _ = fmt.Fprintf(w, format, a...) } // discard: /metrics writes to a client that may be gone
	p("# HELP netops_device_ssh_sessions Open device SSH console sessions, by transport.\n")
	p("# TYPE netops_device_ssh_sessions gauge\n")
	for i, t := range transports {
		p("netops_device_ssh_sessions{transport=%q} %d\n", t, m.sessions[i].Load())
	}
	p("# HELP netops_device_ssh_fallbacks_total Device SSH sessions opened over HTTPS streaming because the WebSocket failed, by reason.\n")
	p("# TYPE netops_device_ssh_fallbacks_total counter\n")
	for i, r := range fallbackReasons {
		p("netops_device_ssh_fallbacks_total{reason=%q} %d\n", r, m.fallbacks[i].Load())
	}
	p("# HELP netops_device_ssh_stream_reconnects_total HTTPS-streaming output streams re-attached to a live device SSH session.\n")
	p("# TYPE netops_device_ssh_stream_reconnects_total counter\n")
	p("netops_device_ssh_stream_reconnects_total %d\n", m.reconnects.Load())
	p("# HELP netops_device_ssh_closed_total Device SSH sessions ended, by close reason.\n")
	p("# TYPE netops_device_ssh_closed_total counter\n")
	for i, r := range Reasons {
		p("netops_device_ssh_closed_total{reason=%q} %d\n", r, m.closed[i].Load())
	}
	p("# HELP netops_device_ssh_refused_total Device SSH session starts refused by a concurrency cap, by cap.\n")
	p("# TYPE netops_device_ssh_refused_total counter\n")
	p("netops_device_ssh_refused_total{cap=%q} %d\n", "user", m.refused[0].Load())
	p("netops_device_ssh_refused_total{cap=%q} %d\n", "global", m.refused[1].Load())
}
